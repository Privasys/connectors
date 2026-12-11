// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package drive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	rc "enclave-os-mini/clients/go/ratls"
)

// driveTEE is the kind of enclave Drive runs in.
const driveTEE = rc.TeeTypeTDX

// Transport is an http.RoundTripper that dials one attested peer, Drive,
// over mutual RA-TLS.
//
// It exists because ordinary TLS would not do. The enclave gateway refuses
// plaintext app traffic, so the call would not arrive; and even if it did,
// server-auth TLS proves only that something answered the name, while this
// leg carries a holder's documents. RA-TLS terminates at the peer enclave
// itself, and the peer's quote is bound to THIS handshake, so a replayed
// certificate or an intercepted session cannot pass.
//
// Deliberately narrower than the harness's transport, which fronts a whole
// tool fleet. A connector has exactly one peer, so there is no dependency
// set to walk and no per-host table: one expected app id, one expected
// workload digest, both pinned by configuration, both fail-closed.
type Transport struct {
	// Host is the only peer this transport will talk to. A request for any
	// other host is refused rather than dialled: a connector with one
	// dependency should not be a general-purpose client, and a control plane
	// that started pointing it elsewhere must not be able to move its traffic.
	Host string

	// ExpectedAppID pins WHO the peer is (OID 4.1), as 32 lowercase hex.
	// Identity rather than measurement, so an ordinary release of the peer
	// does not break the leg.
	ExpectedAppID string

	// ExpectedDigest optionally pins WHAT the peer runs (OID 3.2). Set it
	// when a specific build has been admitted; leaving it empty accepts any
	// build of the pinned app.
	ExpectedDigest string

	Timeout time.Duration

	// id is the container's attested identity, when it runs on the
	// platform. Its manager keeps the identity key and makes the attested
	// connection (EgressIdentity.ConnectCompat): the container never holds it.
	id *rc.EgressIdentity

	// verification names the attestation servers that must confirm the
	// peer's quote: Privasys's, with the bearer the platform hands this
	// workload (rc.PlatformVerification). Built at the first dial and kept;
	// a failure is not kept, so the next dial tries again.
	verification func(context.Context) (rc.QuoteVerification, error)
	qvMu         sync.Mutex
	qv           *rc.QuoteVerification

	once sync.Once
	pool *http.Transport
}

// NewTransport builds the transport from the runtime's environment.
//
// The mutual leg (this connector proving what IT is to Drive) comes from the
// manager, which mints the identity and quotes it per connection. The
// attestation servers and their bearer come from the platform too
// (rc.PlatformVerification), so off the platform every dial is refused.
func NewTransport(host, expectedAppID, expectedDigest string) (*Transport, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil, errors.New("an attested transport needs the peer's hostname")
	}
	appID := NormaliseAppID(expectedAppID)
	if appID == "" {
		return nil, errors.New(
			"an attested transport needs the peer's app id: without it the dial would " +
				"accept any enclave that answers the name")
	}
	t := &Transport{
		Host:           host,
		ExpectedAppID:  appID,
		ExpectedDigest: strings.ToLower(strings.TrimSpace(expectedDigest)),
		Timeout:        20 * time.Second,
		verification:   rc.PlatformVerification,
	}
	if mgr := os.Getenv("PRIVASYS_MANAGER_URL"); mgr != "" {
		t.id = rc.NewEgressIdentity(mgr, os.Getenv("PRIVASYS_CONTAINER_TOKEN"))
	}
	return t, nil
}

// Mutual reports whether this transport can prove what it is to the peer.
// Drive's strict attested-caller check only engages when it can, so a
// deployment that reports false is one where the grant is enforced by key
// alone.
func (t *Transport) Mutual() bool { return t.id != nil }

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("attested: refusing a %s request; this leg carries the holder's documents", req.URL.Scheme)
	}
	if !strings.EqualFold(req.URL.Hostname(), t.Host) {
		return nil, fmt.Errorf("attested: this transport dials %s only, not %s", t.Host, req.URL.Hostname())
	}
	t.once.Do(func() {
		t.pool = &http.Transport{
			DialTLSContext: t.dialVerified,
			// h2 is never negotiated: the RA-TLS dial advertises the splice
			// marker and http/1.1 only.
			ForceAttemptHTTP2:   false,
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     90 * time.Second,
		}
		// Retire verified connections inside the peer's verdict window
		// (verdict.go). The transport lives as long as the process.
		go func() {
			for range time.Tick(verdictWindow / 2) {
				t.pool.CloseIdleConnections()
			}
		}()
	})
	return roundTripStaleVerdict(t.pool, t.pool.CloseIdleConnections, req)
}

// CloseIdleConnections drops pooled channels, so a re-verification happens on
// the next dial.
func (t *Transport) CloseIdleConnections() {
	if t.pool != nil {
		t.pool.CloseIdleConnections()
	}
}

// dialVerified does one attested dial and refuses everything it cannot prove.
//
// Verification happens BEFORE the connection is handed to the pool, so no
// byte of a document can be written to a channel whose far end has not been
// checked. Requests then multiplex over that verified channel until it idles
// out, which is the same verify-once-per-channel argument the platform's
// other pooled attested legs make.
func (t *Transport) dialVerified(ctx context.Context, _ string, addr string) (net.Conn, error) {
	qv, err := t.quoteVerification(ctx)
	if err != nil {
		return nil, fmt.Errorf("attested: no attestation server can check %s, refusing to send anything: %w", t.Host, err)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host, portStr = addr, "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		port = 443
	}

	// A fresh challenge per connection: the peer must bind its quote to THIS
	// handshake, so a replayed quote or an intercepted session cannot pass.
	opts := &rc.Options{ServerName: host, Timeout: t.Timeout}
	var cli *rc.Client
	if t.id != nil {
		// On the platform the manager makes the connection with this
		// container's identity (the old flow only on a host before
		// tdx-v0.2.157).
		cli, err = t.id.ConnectCompat(host, port, opts)
	} else {
		cli, err = rc.Connect(host, port, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("attested: connect %s: %w", host, err)
	}

	// The kind of enclave is what this transport expects, never what the
	// peer says it is: Drive runs on Enclave OS Virtual, so Intel TDX. A
	// connection that brings no evidence at all is refused here too.
	if cli.Evidence() == nil {
		cli.Close()
		return nil, fmt.Errorf("attested: %s sent no attestation evidence, refusing to send anything", host)
	}
	// Every attestation server named must confirm the quote; the client
	// refuses otherwise.
	info, verr := cli.VerifyCertificate(&rc.VerificationPolicy{TEE: driveTEE, QuoteVerification: qv})
	if verr != nil {
		cli.Close()
		return nil, fmt.Errorf(
			"attested: %s failed attestation, refusing to send anything: %w", host, verr)
	}

	if err := t.checkIdentity(info); err != nil {
		cli.Close()
		return nil, err
	}
	return cli.NetConn(), nil
}

// quoteVerification returns the attestation servers, built at the first call
// that succeeds and kept after that.
func (t *Transport) quoteVerification(ctx context.Context) (rc.QuoteVerification, error) {
	t.qvMu.Lock()
	defer t.qvMu.Unlock()
	if t.qv != nil {
		return *t.qv, nil
	}
	if t.verification == nil {
		return rc.QuoteVerification{}, errors.New("no attestation servers are set")
	}
	qv, err := t.verification(ctx)
	if err != nil {
		return rc.QuoteVerification{}, err
	}
	t.qv = &qv
	return qv, nil
}

// checkIdentity holds the peer to what was pinned.
func (t *Transport) checkIdentity(info rc.CertInfo) error {
	appID, digest := "", ""
	for _, ext := range info.CustomOids {
		switch ext.OID {
		case rc.OidWorkloadAppID:
			// The app id is a 16-byte UUID in the certificate. Accept the
			// hex of those bytes, and also a text form, because both
			// spellings appear across the estate and refusing the wrong one
			// would look exactly like an identity mismatch.
			appID = NormaliseAppID(fmt.Sprintf("%x", ext.Value))
			if appID == "" {
				appID = NormaliseAppID(string(ext.Value))
			}
		case rc.OidWorkloadCodeHash:
			digest = strings.ToLower(fmt.Sprintf("%x", ext.Value))
		}
	}
	if appID == "" {
		return errors.New("attested: the peer's certificate carries no app id, so it cannot be the app we pinned")
	}
	if appID != t.ExpectedAppID {
		return fmt.Errorf(
			"attested: %s is app %s, but this connector was configured to trust %s; refusing",
			t.Host, appID, t.ExpectedAppID)
	}
	if t.ExpectedDigest != "" && !strings.EqualFold(digest, t.ExpectedDigest) {
		return fmt.Errorf(
			"attested: %s runs build %s but %s was admitted; refusing (the peer changed since it was pinned)",
			t.Host, orUnset(digest), t.ExpectedDigest)
	}
	return nil
}

// NormaliseAppID accepts the forms an app id arrives in and returns 32
// lowercase hex, or "" for anything else.
func NormaliseAppID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "app:")
	s = strings.ReplaceAll(s, "-", "")
	if len(s) != 32 {
		return ""
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return ""
		}
	}
	return s
}

func orUnset(v string) string {
	if v == "" {
		return "(no workload digest)"
	}
	return v
}
