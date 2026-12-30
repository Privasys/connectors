// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package grant is the connector's half of the capability protocol: what the
// wallet mints when a holder approves, and what every tool call is checked
// against.
//
// The connector is the RESOURCE SERVICE here, the same role Drive plays for
// storage. That matters because it decides where each rule lives. The wallet
// is the attestation-verification point at approval time; this package is the
// enforcement point at request time. Neither trusts the other's word for the
// thing it owns.
//
// Three properties are load-bearing, and each one exists because its absence
// was a real defect somewhere:
//
//   - The OWNER is derived, never named. A request may not say whose resource
//     it wants; the holder is whoever the wallet authenticated. An app that
//     could name a tenant could aim a capability at someone else's data while
//     the approval screen still read truthfully.
//   - The SUBJECT is verified, never supplied. The app id comes from the
//     attested peer identity, not from the request body.
//   - PERMISSIONS are mirrored exactly from what the wallet displayed. Not
//     re-derived from the app's own request, because then the service could
//     mint something wider than the sentence the holder read. Silently
//     narrowing breaks the same promise as widening, so an unknown value is
//     refused rather than dropped.
package grant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// A connector issues ONE kind of capability (a mailbox, a calendar), named by
// the connector and passed to Validate. The vocabulary is closed on the wallet
// side too, and both ends must agree or the holder is shown a sentence that
// does not match what is enforced.

// Permission is the closed vocabulary. What write means is the connector's to
// say (labels and drafts for mail, a tentative event for a calendar). There is
// deliberately no send, no invite and no delete-anything permission, because
// there is no such method on any driver.
type Permission string

const (
	Read  Permission = "read"
	Write Permission = "write"
)

var (
	ErrNoGrant  = errors.New("no live capability for this app and this user")
	ErrExpired  = errors.New("the capability has expired")
	ErrScope    = errors.New("the capability does not cover this")
	ErrBadInput = errors.New("the capability request is malformed")
)

// Grant is one holder's standing approval for one app.
type Grant struct {
	ID string `json:"id"`

	// Subject is the app the capability belongs to, as "app:<32 hex>". Taken
	// from the wallet's VERIFIED view of the requester at approval time.
	Subject string `json:"subject"`

	// UserSub is the holder. Resolved by this service from the authenticated
	// caller, never read out of the request.
	UserSub string `json:"-"`

	// Account is which of the holder's connected accounts this approval
	// covers (credential.Account: the address, lower-cased). Named by the
	// holder on their device, never by the requesting app. "" only on a
	// grant from before connectors held several accounts.
	Account string `json:"account,omitempty"`

	Permissions []Permission `json:"permissions"`
	IssuedAt    time.Time    `json:"issued_at"`
	ExpiresAt   time.Time    `json:"expires_at"`

	// AppName is advisory, for the "apps with access" list. Never used in a
	// decision: names are not identities.
	AppName string `json:"app_name,omitempty"`
}

func (g Grant) Live(now time.Time) bool { return now.Before(g.ExpiresAt) }

func (g Grant) Allows(p Permission) bool {
	for _, have := range g.Permissions {
		if have == p {
			return true
		}
	}
	return false
}

// NormaliseSubject accepts the forms a peer identity arrives in and returns
// the canonical "app:<32 hex>".
//
// Identity, not measurement: a release must not force every holder to approve
// again, so the subject is the app id and the image digest is checked
// elsewhere by the dependency machinery.
func NormaliseSubject(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "app:")
	s = strings.ReplaceAll(s, "-", "")
	if len(s) != 32 {
		return "", fmt.Errorf("%w: an app id is 32 hex characters, got %d", ErrBadInput, len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("%w: an app id must be hex", ErrBadInput)
	}
	return "app:" + s, nil
}

// ParsePermissions mirrors what the wallet displayed.
func ParsePermissions(in []string) ([]Permission, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: no permissions were requested", ErrBadInput)
	}
	seen := map[Permission]bool{}
	var out []Permission
	for _, s := range in {
		p := Permission(strings.ToLower(strings.TrimSpace(s)))
		switch p {
		case Read, Write:
		default:
			// Refused, not dropped. Dropping would mint something narrower
			// than the sentence the holder read, which is its own kind of lie.
			return nil, fmt.Errorf("%w: %q is not a permission this service issues", ErrBadInput, s)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// Request is the wallet's mint call, forwarded from the requesting app but
// with the fields that matter replaced by what the wallet VERIFIED.
type Request struct {
	Nonce string `json:"nonce"`

	// SubjectAppID is the wallet's verified view of who is asking, from the
	// attestation rather than from the payload.
	SubjectAppID string `json:"subject_app_id"`

	BindingPubKey string   `json:"binding_pubkey"`
	ExpiresUnix   int64    `json:"expires_unix"`
	Kind          string   `json:"kind"`
	Permissions   []string `json:"permissions"`

	// Opaque, forwarded verbatim by the wallet, interpreted here. It must NOT
	// be able to name a mailbox or a holder: see Validate.
	Req map[string]any `json:"request"`

	// Setup is what the HOLDER typed on the wallet's approval screen, the
	// answers to the schema the connector declared (plan §3.7): an address
	// and a password, or the code from a sign-in the wallet held the browser
	// for. Composed by the wallet from the holder's own input, never by the
	// requesting app, and used to connect the credential before the
	// capability is minted. Absent when the holder had nothing to answer.
	Setup map[string]any `json:"setup,omitempty"`
}

// maxLifetime bounds what this service will issue whatever the wallet asks.
// The wallet chooses the expiry per kind and is trusted to be sane, but a
// resource service that will mint an unbounded capability on request has no
// business holding anyone's mail.
const maxLifetime = 180 * 24 * time.Hour

// Validate checks everything that must be true before a grant is minted. kind
// is the one capability kind the connector issues.
func (r Request) Validate(now time.Time, kind string) (subject string, perms []Permission, err error) {
	if strings.TrimSpace(r.Nonce) == "" {
		return "", nil, fmt.Errorf("%w: no nonce", ErrBadInput)
	}
	if r.Kind != kind {
		return "", nil, fmt.Errorf("%w: this service issues %q, not %q", ErrBadInput, kind, r.Kind)
	}
	subject, err = NormaliseSubject(r.SubjectAppID)
	if err != nil {
		return "", nil, err
	}
	perms, err = ParsePermissions(r.Permissions)
	if err != nil {
		return "", nil, err
	}
	exp := time.Unix(r.ExpiresUnix, 0)
	if r.ExpiresUnix == 0 || !exp.After(now) {
		return "", nil, fmt.Errorf("%w: the expiry is missing or already past", ErrBadInput)
	}
	if exp.Sub(now) > maxLifetime {
		return "", nil, fmt.Errorf("%w: %s is longer than this service will issue", ErrBadInput, exp.Sub(now).Round(time.Hour))
	}

	// S4, and the reason this check exists at all: the first design let the
	// requesting app compose a body that could name a tenant, so an app could
	// aim the capability at data the holder happens to have rights in. The
	// holder would read a truthful screen and approve the wrong thing.
	for _, forbidden := range []string{"user", "sub", "subject", "account", "mailbox", "calendar", "tenant", "owner", "holder", "email", "address"} {
		if _, ok := r.Req[forbidden]; ok {
			return "", nil, fmt.Errorf(
				"%w: a request may not name whose resource it wants (%q); the holder is whoever approved it",
				ErrBadInput, forbidden)
		}
	}
	return subject, perms, nil
}

// ---------------------------------------------------------------- store

// Store holds grants. In production this is Memory, beside the credential:
// both live only in this process, both go at a restart, and both come back
// with the wallet's next mint. Revoking here is what makes the holder's own
// revoke button the real thing rather than a request we honour.
type Store interface {
	// Mint keeps one live grant per (app, account): re-approving replaces.
	Mint(ctx context.Context, userSub string, g Grant) (Grant, error)
	// Find returns the grant for one app, acting for one user, over one of
	// their accounts: ErrNoGrant, or ErrExpired for one that lapsed.
	Find(ctx context.Context, userSub, subject, account string) (Grant, error)
	// ForApp lists the live grants one app holds for one user, one per
	// account, sorted by account.
	ForApp(ctx context.Context, userSub, subject string) []Grant
	List(ctx context.Context, userSub string) ([]Grant, error)
	// Revoke ends one of the holder's grants and returns it. ErrGone says
	// this holder already revoked that id; ErrNoGrant says it was never
	// theirs, and is deliberately the same answer as "never existed", because
	// whether an id exists is not something to confirm to a caller who does
	// not hold it.
	Revoke(ctx context.Context, userSub, id string) (Grant, error)
	// Revoked says the holder revoked this app's access to this account and
	// has not approved it again since; an account of "" asks about any of
	// them. It is what lets a refusal say "revoked" instead of "ask the
	// holder's device", which is the difference between an agent that stops
	// and one that asks again the moment the holder said no.
	Revoked(ctx context.Context, userSub, subject, account string) bool
	// ByID returns a live grant by its id, with the holder it belongs to: how
	// an app names the holder by the capability it was given rather than by
	// an identifier it would have to share with this service. ErrNoGrant or
	// ErrExpired otherwise.
	ByID(ctx context.Context, id string) (userSub string, g Grant, err error)
	// RevokedID says a holder revoked this grant id, asked by the app it was
	// issued to. Any other app gets false, the answer for an id that never
	// existed: whether an id exists is not something to confirm to an app
	// that does not hold it.
	RevokedID(ctx context.Context, subject, id string) bool
	// Close forgets every grant of every holder; the store stays usable.
	Close() error
}

// ErrGone is a revoke of something the same holder already revoked.
var ErrGone = errors.New("the capability was already revoked")

// Memory is the in-process store, and the only one. It loses grants on
// restart, which for a capability is the safe direction to fail, and the
// price the design accepts (2026-09-17): the holder is asked once more on
// their phone and the credential comes back with the capability.
type Memory struct {
	mu      sync.Mutex
	by      map[string][]Grant           // userSub -> grants
	gone    map[string]map[string]string // userSub -> ids this holder revoked -> the app each was issued to
	revoked map[string]map[string]bool   // userSub -> app+account the holder revoked, until approved again
}

func NewMemory() *Memory {
	return &Memory{by: map[string][]Grant{}, gone: map[string]map[string]string{}, revoked: map[string]map[string]bool{}}
}

func (m *Memory) Mint(_ context.Context, userSub string, g Grant) (Grant, error) {
	if strings.TrimSpace(userSub) == "" {
		return Grant{}, fmt.Errorf("%w: no holder", ErrBadInput)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	g.ID = newID()
	g.UserSub = userSub
	g.IssuedAt = time.Now()

	// One live grant per app, account and holder. Re-approving replaces
	// rather than accumulates, so the "apps with access" list stays something
	// a person can read and a revoke removes the access rather than one of
	// several copies. Another account of the same app is another grant.
	g.Account = accountKey(g.Account)
	kept := m.by[userSub][:0]
	for _, old := range m.by[userSub] {
		if old.Subject != g.Subject || old.Account != g.Account {
			kept = append(kept, old)
		}
	}
	m.by[userSub] = append(kept, g)
	delete(m.revoked[userSub], revokedKey(g.Subject, g.Account))
	return g, nil
}

func (m *Memory) Find(_ context.Context, userSub, subject, account string) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	account = accountKey(account)
	for _, g := range m.by[userSub] {
		if g.Subject != subject || g.Account != account {
			continue
		}
		if !g.Live(now) {
			return Grant{}, ErrExpired
		}
		return g, nil
	}
	return Grant{}, ErrNoGrant
}

func (m *Memory) ByID(_ context.Context, id string) (string, Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id == "" {
		return "", Grant{}, ErrNoGrant
	}
	now := time.Now()
	for userSub, gs := range m.by {
		for _, g := range gs {
			if g.ID != id {
				continue
			}
			if !g.Live(now) {
				return "", Grant{}, ErrExpired
			}
			return userSub, g, nil
		}
	}
	return "", Grant{}, ErrNoGrant
}

func (m *Memory) ForApp(_ context.Context, userSub, subject string) []Grant {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var out []Grant
	for _, g := range m.by[userSub] {
		if g.Subject == subject && g.Live(now) {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account < out[j].Account })
	return out
}

func (m *Memory) List(_ context.Context, userSub string) ([]Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var out []Grant
	for _, g := range m.by[userSub] {
		if g.Live(now) {
			out = append(out, g)
		}
	}
	return out, nil
}

func (m *Memory) Revoke(_ context.Context, userSub, id string) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.by[userSub][:0]
	var gone *Grant
	for _, g := range m.by[userSub] {
		if g.ID == id {
			if m.revoked[userSub] == nil {
				m.revoked[userSub] = map[string]bool{}
			}
			m.revoked[userSub][revokedKey(g.Subject, g.Account)] = true
			revoked := g
			gone = &revoked
			continue
		}
		kept = append(kept, g)
	}
	m.by[userSub] = kept
	if gone == nil {
		if _, ok := m.gone[userSub][id]; ok {
			return Grant{}, ErrGone
		}
		return Grant{}, ErrNoGrant
	}
	m.remember(userSub, id, gone.Subject)
	return *gone, nil
}

// revokedKey names one app's access to one account.
func revokedKey(subject, account string) string { return subject + "\x00" + account }

// accountKey is credential.Account, repeated here so this package keeps no
// dependency on the credential store.
func accountKey(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// remember keeps the id of a revoked grant, per holder, so a second revoke of
// the same one can be told from a revoke of something that was never theirs.
// Bounded: the ids are only there to answer 410 rather than 404 to a wallet
// that retried, and a holder does not revoke a thousand times.
func (m *Memory) remember(userSub, id, subject string) {
	if m.gone[userSub] == nil {
		m.gone[userSub] = map[string]string{}
	}
	if len(m.gone[userSub]) >= goneKept {
		for k := range m.gone[userSub] {
			delete(m.gone[userSub], k)
			break
		}
	}
	m.gone[userSub][id] = subject
}

func (m *Memory) Revoked(_ context.Context, userSub, subject, account string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if account = accountKey(account); account != "" {
		return m.revoked[userSub][revokedKey(subject, account)]
	}
	prefix := subject + "\x00"
	for k := range m.revoked[userSub] {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func (m *Memory) RevokedID(_ context.Context, subject, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if subject == "" || id == "" {
		return false
	}
	for _, ids := range m.gone {
		if s, ok := ids[id]; ok {
			return s == subject
		}
	}
	return false
}

// goneKept bounds the revoked ids remembered per holder.
const goneKept = 64

// Close forgets every grant. The store stays usable, so a reconfiguration
// forgets everyone without replacing it.
func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.by = map[string][]Grant{}
	m.gone = map[string]map[string]string{}
	m.revoked = map[string]map[string]bool{}
	return nil
}

// NewID mints a grant id: 16 random bytes, hex.
func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newID() string { return NewID() }
