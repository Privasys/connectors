// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package ews reads a mailbox on an Exchange server a company runs itself,
// over Exchange Web Services. It is what the mail and the calendar connector
// share: signing in, the connection, and the requests.
//
// It only reads. No request here creates, changes, moves, sends or deletes
// anything, so "read-only" is a property of the code rather than of a flag.
//
// Nothing has to change on the server. Its web services are on by default
// and take Windows authentication (NTLM); Basic is used only where a server
// offers nothing better and the holder agreed, and either only inside TLS with the certificate
// checked in full.
package ews

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/connectors/sdk/dial"
)

var (
	// ErrLogin is a server that answered and refused the sign-in. A client
	// that met it signs in no more: a company's directory locks an account
	// after a few wrong passwords, and an agent that retries would do that to
	// the holder the day they changed theirs.
	ErrLogin = errors.New("the Exchange server refused the sign-in")
	// ErrBasicOnly is a server whose only sign-in sends it the password
	// itself, which the holder has not agreed to.
	ErrBasicOnly = errors.New("the Exchange server only accepts the password itself, not NTLM")
	// ErrDenied is a sign-in that worked for someone who may not open this
	// mailbox.
	ErrDenied = errors.New("this sign-in may not open that mailbox")
	// ErrClosed is a client whose holder's access has ended.
	ErrClosed = errors.New("the Exchange connection was closed")
	// ErrUnreachable is a server that could not be reached, or that is not
	// an Exchange server's web services.
	ErrUnreachable = errors.New("the Exchange server could not be reached")
	// ErrBlocked is a server at an address this service will not connect to.
	ErrBlocked = dial.ErrBlocked
	// ErrNotFound is an item or folder the mailbox does not have.
	ErrNotFound = errors.New("the mailbox has no such item")
	// ErrTooLarge is an answer or a file past this service's bound.
	ErrTooLarge = errors.New("larger than this service will read")
)

const (
	maxAnswer = 16 << 20
	// MaxAttachment bounds one attachment's own bytes.
	MaxAttachment = 20 << 20
	// base64 is a third larger, and the envelope around it is small.
	maxAttachmentAnswer = MaxAttachment/3*4 + 1<<20

	callTimeout = 60 * time.Second
)

// Config is one mailbox on one server.
type Config struct {
	// Endpoint is the server's web services URL, always https.
	Endpoint string
	// Mailbox is the address of the mailbox to open. Named in every request,
	// so the server, not this service, decides whether the person signing in
	// may read it.
	Mailbox string
	// User is the sign-in name: an address, or DOMAIN\name.
	User     string
	Password string
	// AllowBasic is the holder's word that the password itself may be sent
	// to a server that takes nothing better.
	AllowBasic bool

	// Transport is for tests alone; nil is the guarded one.
	Transport *http.Transport
}

// Client is one signed-in connection. NTLM signs in a CONNECTION, not a
// request, so each Client has a transport of its own, holding one connection
// that is never shared: another person's request on it would run as this one.
type Client struct {
	cfg  Config
	host string
	http *http.Client
	tr   *http.Transport

	// life ends at Close, and every call and wait with it.
	life context.Context
	end  context.CancelFunc

	mu      sync.Mutex
	basic   bool
	refused error
}

// NewTransport is the transport every request here goes through: public
// addresses only, no proxy, HTTP/1.1 (NTLM cannot run over HTTP/2), one
// connection.
func NewTransport() *http.Transport {
	return &http.Transport{
		DialContext:            dial.Public(dial.HTTPS),
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  callTimeout,
		MaxResponseHeaderBytes: 256 << 10,
		MaxConnsPerHost:        1,
		MaxIdleConnsPerHost:    1,
		IdleConnTimeout:        90 * time.Second,
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Open prepares a client; the first request signs in.
func Open(cfg Config) (*Client, error) {
	u, err := Endpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(cfg.User, "\x00\r\n") || cfg.User == "" || cfg.Password == "" {
		return nil, fmt.Errorf("%w: a sign-in name and a password are both needed", ErrLogin)
	}
	cfg.Endpoint = u.String()
	tr := cfg.Transport
	if tr == nil {
		tr = NewTransport()
	}
	life, end := context.WithCancel(context.Background())
	return &Client{cfg: cfg, host: u.Hostname(), tr: tr, http: &http.Client{Transport: tr, CheckRedirect: noRedirect}, life: life, end: end}, nil
}

// Bind returns ctx ended also by Close, for a caller that waits between
// calls.
func (c *Client) Bind(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.life, cancel)
	return ctx, func() { stop(); cancel() }
}

// Endpoint checks a server given as a host or a URL and returns its web
// services URL.
func Endpoint(s string) (*url.URL, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("the Exchange server must be a host name or an https URL")
	}
	if u.Port() != "" && u.Port() != "443" {
		return nil, fmt.Errorf("this service reaches Exchange servers on port 443 only, not %s; if yours is published on another port, it cannot be connected here yet", u.Port())
	}
	out := &url.URL{Scheme: "https", Host: strings.ToLower(u.Hostname()), Path: u.Path}
	if out.Path == "" || out.Path == "/" {
		out.Path = "/EWS/Exchange.asmx"
	}
	return out, nil
}

// Close ends whatever is running and drops the connection, for good: a
// holder's revoke must not wait for a call in flight, nor be followed by
// another one.
func (c *Client) Close() error {
	c.end()
	c.tr.CloseIdleConnections()
	return nil
}

// Mailbox is the address this client reads.
func (c *Client) Mailbox() string { return c.cfg.Mailbox }

const (
	nsSoap     = "http://schemas.xmlsoap.org/soap/envelope/"
	nsTypes    = "http://schemas.microsoft.com/exchange/services/2006/types"
	nsMessages = "http://schemas.microsoft.com/exchange/services/2006/messages"
)

// call sends one request and decodes the answer's body into out.
func (c *Client) call(ctx context.Context, body string, limit int64, out any) error {
	// Exchange2013_SP1 is the last schema version there is: every later
	// server takes it.
	env := `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="` + nsSoap + `" xmlns:t="` + nsTypes + `" xmlns:m="` + nsMessages + `">` +
		`<s:Header><t:RequestServerVersion Version="Exchange2013_SP1"/></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
	ctx, cancel := c.Bind(ctx)
	defer cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.life.Err() != nil {
		return ErrClosed
	}
	if c.refused != nil {
		return c.refused
	}
	ctx, cancelCall := context.WithTimeout(ctx, callTimeout)
	defer cancelCall()
	status, raw, err := c.send(ctx, []byte(env), limit)
	if err != nil {
		if errors.Is(err, ErrLogin) {
			c.refused = err
		}
		return err
	}
	var answer struct {
		Body struct {
			Fault *fault `xml:"Fault"`
			Inner []byte `xml:",innerxml"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(raw, &answer); err != nil {
		return fmt.Errorf("%w: it answered %d with something that is not Exchange's", ErrUnreachable, status)
	}
	if answer.Body.Fault != nil {
		return answer.Body.Fault.err()
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: it answered %d", ErrUnreachable, status)
	}
	return xml.Unmarshal(raw, out)
}

type fault struct {
	String string `xml:"faultstring"`
	Code   string `xml:"detail>ResponseCode"`
}

func (f *fault) err() error { return &ResponseError{Code: f.Code, Text: f.String} }

// ResponseError is Exchange's own refusal of a request.
type ResponseError struct{ Code, Text string }

func (e *ResponseError) Error() string {
	text := e.Text
	if len(text) > 300 {
		text = text[:300]
	}
	return "Exchange answered " + e.Code + ": " + text
}

// Is maps the codes callers act on.
func (e *ResponseError) Is(target error) bool {
	switch target {
	case ErrNotFound:
		switch e.Code {
		case "ErrorItemNotFound", "ErrorInvalidId", "ErrorInvalidIdMalformed", "ErrorInvalidIdEmpty", "ErrorFolderNotFound",
			"ErrorAttachmentNotFound", "ErrorInvalidAttachmentId", "ErrorInvalidIdNotAnItemAttachmentId", "ErrorCannotOpenFileAttachment":
			return true
		}
	case ErrDenied:
		switch e.Code {
		case "ErrorAccessDenied", "ErrorNonExistentMailbox", "ErrorAccountDisabled", "ErrorMissingEmailAddress":
			return true
		}
	}
	return false
}

// send posts one envelope, signing the connection in when the server asks.
func (c *Client) send(ctx context.Context, env []byte, limit int64) (int, []byte, error) {
	if !c.basic {
		// The connection may be signed in already.
		res, err := c.post(ctx, env, "", limit)
		if err != nil {
			return 0, nil, err
		}
		if res.status != http.StatusUnauthorized {
			return res.status, res.body, nil
		}
		if scheme := ntlmScheme(res.schemes); scheme != "" {
			return c.sendNTLM(ctx, env, scheme, limit)
		}
		if !offers(res.schemes, "Basic") {
			return 0, nil, fmt.Errorf("%w: it offers no sign-in this service supports (NTLM or Basic)", ErrUnreachable)
		}
		if !c.cfg.AllowBasic {
			return 0, nil, ErrBasicOnly
		}
		c.basic = true
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(c.cfg.User+":"+c.cfg.Password))
	res, err := c.post(ctx, env, auth, limit)
	if err != nil {
		return 0, nil, err
	}
	if res.status == http.StatusUnauthorized {
		return 0, nil, ErrLogin
	}
	return res.status, res.body, nil
}

func (c *Client) sendNTLM(ctx context.Context, env []byte, scheme string, limit int64) (int, []byte, error) {
	open := negotiateMessage()
	first, err := c.post(ctx, nil, scheme+" "+base64.StdEncoding.EncodeToString(open), limit)
	if err != nil {
		return 0, nil, err
	}
	var token string
	for _, h := range first.schemes {
		if rest, ok := cutPrefixFold(h, scheme+" "); ok {
			token = strings.TrimSpace(rest)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil || first.status != http.StatusUnauthorized || token == "" {
		return 0, nil, fmt.Errorf("%w: it did not continue the NTLM sign-in", ErrLogin)
	}
	ch, err := parseChallenge(raw)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrLogin, err)
	}
	domain, user := "", c.cfg.User
	if d, u, ok := strings.Cut(user, `\`); ok {
		domain, user = d, u
	}
	in := ntlmInput{domain: domain, user: user, password: c.cfg.Password, host: c.host, now: time.Now(), nonce: newNonce()}
	if first.tls == nil || len(first.tls.PeerCertificates) == 0 {
		return 0, nil, fmt.Errorf("%w: the connection is not encrypted", ErrUnreachable)
	}
	in.binding = channelBinding(first.tls.PeerCertificates[0])
	last, err := c.post(ctx, env, scheme+" "+base64.StdEncoding.EncodeToString(authenticateMessage(open, ch, in)), limit)
	if err != nil {
		return 0, nil, err
	}
	if last.status == http.StatusUnauthorized {
		if !last.reused {
			return 0, nil, fmt.Errorf("%w: the connection closed in the middle of the sign-in", ErrUnreachable)
		}
		return 0, nil, ErrLogin
	}
	return last.status, last.body, nil
}

type answer struct {
	status  int
	body    []byte
	schemes []string
	tls     *tls.ConnectionState
	reused  bool
}

// post is one round trip, the body read to its end so the connection stays
// usable for the next step of a sign-in.
func (c *Client) post(ctx context.Context, env []byte, auth string, limit int64) (answer, error) {
	return post(ctx, c.http, c.cfg.Endpoint, env, auth, limit)
}

func post(ctx context.Context, cl *http.Client, to string, env []byte, auth string, limit int64) (answer, error) {
	var out answer
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { out.reused = i.Reused }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(env))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("Accept", "text/xml")
	// Said plainly: an administrator can allow or block a client by this name.
	req.Header.Set("User-Agent", "Privasys-Connector/1.0 (EWS, read-only)")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := cl.Do(req)
	if err != nil {
		return out, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer res.Body.Close()
	out.status, out.tls, out.schemes = res.StatusCode, res.TLS, res.Header.Values("WWW-Authenticate")
	out.body, err = io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return out, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	if int64(len(out.body)) > limit {
		return out, ErrTooLarge
	}
	return out, nil
}

// ntlmScheme picks the header scheme NTLM runs under: its own name, or
// Negotiate, under which IIS takes the same messages.
func ntlmScheme(schemes []string) string {
	for _, s := range []string{"NTLM", "Negotiate"} {
		if offers(schemes, s) {
			return s
		}
	}
	return ""
}

func offers(schemes []string, name string) bool {
	for _, h := range schemes {
		for _, part := range strings.Split(h, ",") {
			f := strings.Fields(part)
			if len(f) > 0 && strings.EqualFold(f[0], name) {
				return true
			}
		}
	}
	return false
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
