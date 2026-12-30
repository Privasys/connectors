// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package api is the connector's HTTP surface: the tools an attested agent
// calls, over the shell every connector shares (the sdk's package connector).
//
// What is the mail connector's here is the tool list, the mailbox connection
// each tool runs against, the two ways a mailbox is connected (setup.go for
// an app password, signin.go for a Google or Microsoft sign-in), and the
// mapping of the driver's errors to statuses. Who the holder is, who a call
// acts for, the capability check, the credential refusal, the wallet-facing
// routes, the catalogue, the configure gate and the OAuth dance are the
// sdk's, so they are the same code in every connector rather than equivalent
// code.
//
// The tool surface is the smallest thing that does the job. There is no send,
// no folder management and no arbitrary IMAP: every capability omitted is one
// a message cannot talk the model into using.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	manifest "github.com/Privasys/connectors/mail"
	"github.com/Privasys/connectors/mail/internal/config"
	"github.com/Privasys/connectors/mail/internal/ewsdrv"
	"github.com/Privasys/connectors/mail/internal/imapdrv"
	"github.com/Privasys/connectors/mail/internal/mail"
	"github.com/Privasys/connectors/mail/internal/store"
	"github.com/Privasys/connectors/sdk/caller"
	"github.com/Privasys/connectors/sdk/configure"
	"github.com/Privasys/connectors/sdk/connector"
	"github.com/Privasys/connectors/sdk/credential"
	"github.com/Privasys/connectors/sdk/ews"
	"github.com/Privasys/connectors/sdk/feed"
	"github.com/Privasys/connectors/sdk/grant"
	"github.com/Privasys/connectors/sdk/holder"
	"github.com/Privasys/connectors/sdk/oauth"
	"github.com/Privasys/connectors/sdk/provider"
	"github.com/Privasys/connectors/sdk/web"
)

// The headers are the sdk's; named here so this package reads as it did.
const (
	SubjectHeader      = caller.SubjectHeader
	PeerAppHeader      = caller.PeerAppHeader
	PeerVerifiedHeader = caller.PeerVerifiedHeader
	RelaySubjectHeader = holder.RelaySubjectHeader
)

// idleTTL is how long an unused mailbox connection is kept. IMAP connections
// are cheap but not free, and a connector serving many users should not hold
// one open per user forever.
const idleTTL = 20 * time.Minute

type Server struct {
	// svc is the shell: credentials, capabilities, the holder, the routes.
	svc *connector.Service[store.Account]

	// who says from an address alone whether the mailbox is at Google, at
	// Microsoft or somewhere we reach directly; a test replaces it with a
	// table that never touches DNS.
	who *provider.Resolver

	// open opens a mailbox; a test replaces it with a fake so nothing is
	// dialled. Both the probe at connect time and the pooled connections go
	// through it.
	open func(ctx context.Context, cfg imapdrv.Config) (mail.Driver, error)

	// finder looks for a company's own Exchange server, and openExchange
	// opens a mailbox on one; a test replaces both.
	finder       *ews.Finder
	openExchange func(ctx context.Context, cfg ews.Config) (mail.Driver, error)

	// flows runs the Google and Microsoft sign-ins behind the two OAuth
	// routes; http reaches their token endpoints, and microsoftTokenURL is
	// the one refresh the sdk does not do (signin.go). A test points them
	// at fakes.
	flows             *oauth.Multi
	http              *http.Client
	microsoftTokenURL string

	cfgMu sync.Mutex
	cfg   config.Config

	mu    sync.Mutex
	conns map[string]*conn
	// feeds holds a SECOND mailbox connection per subject, for the change
	// feed alone. `changes` parks its connection in IDLE for up to a minute,
	// and the driver serialises calls on one connection, so with a single
	// connection every other tool call of a run waited behind the feed (first
	// unattended runs, 2026-09-15: get_message took a minute each and the
	// run looked dead). The feed gets its own connection; the run's calls
	// share the other.
	feeds map[string]*conn
}

type conn struct {
	drv  mail.Driver
	used time.Time
}

// New builds the connector over its stores. requireGrant is taken explicitly
// rather than defaulted, because the zero value being permissive would be
// exactly the wrong default.
func New(s store.Store, g grant.Store, requireGrant bool) *Server {
	srv := &Server{
		conns: map[string]*conn{}, feeds: map[string]*conn{},
		who:               provider.Default(),
		finder:            ews.DefaultFinder(),
		http:              &http.Client{Timeout: 30 * time.Second},
		microsoftTokenURL: microsoft.TokenURL,
	}
	srv.open = func(_ context.Context, cfg imapdrv.Config) (mail.Driver, error) { return imapdrv.Open(cfg) }
	srv.openExchange = func(_ context.Context, cfg ews.Config) (mail.Driver, error) { return ewsdrv.Open(cfg) }
	srv.flows = oauth.NewMulti(mail.Kind)
	for slug, p := range map[string]oauth.Provider{string(provider.Google): google, string(provider.Microsoft): microsoft} {
		f := srv.flows.Add(slug, p)
		f.Identify = srv.identify
	}
	srv.svc = connector.New(connector.Options[store.Account]{
		Kind:     mail.Kind,
		Resource: "mailbox",
		Name:     "Privasys Mail Connector",
		Note: "Reads one mailbox for one attested agent, under a capability the holder approved on their device. " +
			"There is no page to connect a mailbox on: the holder's wallet asks for the address on the approval screen, " +
			"then holds the browser for a Google or Microsoft sign-in, and this service keeps the credential only in memory.",
		Credentials:  s,
		Grants:       g,
		RequireGrant: requireGrant,
		Setup:        &setup{s: srv},
		Label:        func(a store.Account) string { return a.User },
		Describe:     describe,
		Category:     "Mail",
		Manifest:     manifest.Manifest(),
		// A pooled IMAP session is the credential in use, and one that
		// outlived the credential would keep reading a mailbox the holder
		// just withdrew until the idle reaper found it.
		OnForget:    srv.dropConn,
		OnForgetAll: srv.closeAll,
	})
	go srv.reapIdle()
	return srv
}

// SetVerifier installs the holder-token verifier.
func (s *Server) SetVerifier(v holder.Verifier) { s.svc.SetVerifier(v) }

// SetConfigurable arms the configure endpoint, and takes the OAuth clients
// from the settings now and after every configure.
func (s *Server) SetConfigurable(g *configure.Gate[config.Config]) {
	g.OnApply = s.applyConfig
	if cur, set := g.Current(); set {
		s.applyConfig(cur)
	}
	s.svc.SetConfig(g)
}

func (s *Server) applyConfig(c config.Config) {
	s.cfgMu.Lock()
	s.cfg = c
	s.cfgMu.Unlock()
	s.flows.Flow(string(provider.Google)).SetClient(c.GoogleClientID, c.GoogleClientSecret)
	s.flows.Flow(string(provider.Microsoft)).SetClient(c.MicrosoftClientID, c.MicrosoftClientSecret)
}

func (s *Server) config() config.Config {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.cfg
}

// credStore and grantStore read the current stores through the shell.
func (s *Server) credStore() store.Store  { return s.svc.Credentials() }
func (s *Server) grantStore() grant.Store { return s.svc.Grants() }

func (s *Server) configured() bool { return s.svc.Configured() }

// authorise is the shell's two-question check, kept callable here for the
// tests that read its sentences.
func (s *Server) authorise(r *http.Request, sub string, need grant.Permission) error {
	return s.svc.Authorise(r, sub, "", need)
}

// describe says which product a connected mailbox is, for the holder's
// wallet to group by: a Google or Microsoft sign-in is Gmail or Outlook, and
// a mailbox reached directly is email at its own domain.
func describe(a store.Account) connector.Description {
	switch a.Provider {
	case store.ProviderGoogle:
		return connector.Description{ProviderID: "google", ProviderName: "Google", Product: "Gmail"}
	case store.ProviderMicrosoft:
		return connector.Description{ProviderID: "microsoft", ProviderName: "Microsoft", Product: "Outlook"}
	}
	domain := provider.Domain(a.User)
	if a.Provider == store.ProviderExchange {
		return connector.Description{ProviderID: domain, ProviderName: domain, Product: "Exchange"}
	}
	return connector.Description{ProviderID: domain, ProviderName: domain, Product: "Email"}
}

// poolKey is one connection pool entry: one holder's one account.
func poolKey(sub, account string) string { return sub + "\x00" + credential.Account(account) }

// Close forgets every credential and closes every cached mailbox connection.
func (s *Server) Close() error { return s.svc.Close() }

func (s *Server) reapIdle() {
	for range time.Tick(time.Minute) {
		var gone []*conn
		s.mu.Lock()
		for _, pool := range []map[string]*conn{s.conns, s.feeds} {
			for sub, c := range pool {
				if time.Since(c.used) > idleTTL {
					gone = append(gone, c)
					delete(pool, sub)
				}
			}
		}
		s.mu.Unlock()
		for _, c := range gone {
			_ = c.drv.Close()
		}
	}
}

// dropConn closes and forgets both of a subject's mailbox connections: the
// tools' and the feed's. Called when the credential they were opened with
// is replaced or forgotten.
func (s *Server) dropConn(sub, account string) {
	// Forgotten under the lock, closed outside it: a close can take seconds
	// (a LOGOUT to the provider), and every other holder's calls wait on
	// this lock. One account's connections: the holder's others stay open.
	key := poolKey(sub, account)
	var gone []*conn
	s.mu.Lock()
	for _, pool := range []map[string]*conn{s.conns, s.feeds} {
		if c, ok := pool[key]; ok {
			gone = append(gone, c)
			delete(pool, key)
		}
	}
	s.mu.Unlock()
	for _, c := range gone {
		_ = c.drv.Close()
	}
}

// closeAll drops every mailbox connection this process holds.
func (s *Server) closeAll() {
	var gone []*conn
	s.mu.Lock()
	for _, pool := range []map[string]*conn{s.conns, s.feeds} {
		for sub, c := range pool {
			gone = append(gone, c)
			delete(pool, sub)
		}
	}
	s.mu.Unlock()
	for _, c := range gone {
		_ = c.drv.Close()
	}
}

// driverFor opens or reuses the mailbox for one subject: the connection the
// tools share.
func (s *Server) driverFor(ctx context.Context, sub string) (mail.Driver, error) {
	return s.driverIn(ctx, sub, s.conns)
}

// feedDriverFor opens or reuses the subject's change-feed connection, kept
// apart from the tools' one so a parked IDLE never delays a run.
func (s *Server) feedDriverFor(ctx context.Context, sub string) (mail.Driver, error) {
	return s.driverIn(ctx, sub, s.feeds)
}

func (s *Server) driverIn(ctx context.Context, sub string, pool map[string]*conn) (mail.Driver, error) {
	account := connector.AccountOf(ctx)
	key := poolKey(sub, account)
	s.mu.Lock()
	if c, ok := pool[key]; ok {
		c.used = time.Now()
		s.mu.Unlock()
		return c.drv, nil
	}
	s.mu.Unlock()

	acct, err := s.credStore().Get(ctx, sub, account)
	if err != nil {
		return nil, err
	}
	var drv mail.Driver
	if acct.Provider == store.ProviderExchange {
		drv, err = s.openExchange(ctx, exchangeConfig(acct))
	} else {
		drv, err = s.open(ctx, s.driverConfig(sub, account, acct))
	}
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := pool[key]; ok { // lost a race; keep the winner
		_ = drv.Close()
		c.used = time.Now()
		return c.drv, nil
	}
	pool[key] = &conn{drv: drv, used: time.Now()}
	return drv, nil
}

// exchangeConfig is how a mailbox on a company's own server is opened.
func exchangeConfig(a store.Account) ews.Config {
	return ews.Config{Endpoint: a.Host, Mailbox: a.User, User: a.SignInName, Password: a.Secret, AllowBasic: a.AllowBasic}
}

// driverConfig is how a mailbox is dialled: an app password with LOGIN, or
// an access token over XOAUTH2, minted from the kept refresh token as
// needed.
func (s *Server) driverConfig(sub, account string, acct store.Account) imapdrv.Config {
	cfg := imapdrv.Config{Host: acct.Host, User: acct.User, OwnDomains: acct.OwnDomains}
	if acct.SignedIn() {
		cfg.Token = s.tokenSource(sub, account)
	} else {
		cfg.Password = acct.Secret
	}
	return cfg
}

// Routes returns the mux. Tool endpoints mirror the manifest exactly.
func (s *Server) Routes() *http.ServeMux {
	m := http.NewServeMux()
	s.svc.Mount(m)
	s.flows.Routes(m)

	// The permission each tool needs. Reading and writing are different
	// sentences on the holder's approval screen, so they are different checks
	// here: a holder who approved read-only must not find the agent labelling.
	s.tool(m, "/tools/list_messages", grant.Read, s.listMessages)
	s.tool(m, "/tools/get_message", grant.Read, s.getMessage)
	s.tool(m, "/tools/get_attachment", grant.Read, s.getAttachment)
	s.tool(m, "/tools/get_thread", grant.Read, s.getThread)
	s.tool(m, "/tools/search", grant.Read, s.search)
	s.tool(m, "/tools/list_sent", grant.Read, s.listSent)
	s.svc.ToolOverAccounts(m, "/tools/account", grant.Read, s.account)
	s.tool(m, "/tools/set_labels", grant.Write, s.setLabels)
	s.tool(m, "/tools/mark_read", grant.Write, s.markRead)
	s.tool(m, "/tools/create_draft", grant.Write, s.createDraft)
	s.tool(m, "/tools/delete_draft", grant.Write, s.deleteDraft)
	s.tool(m, "/tools/changes", grant.Read, s.changes)

	return m
}

// handler is one tool: it gets the acting subject and a live mailbox, and
// returns something JSON-encodable.
type handler func(ctx context.Context, sub string, drv mail.Driver, body json.RawMessage) (any, error)

// tool registers one tool through the shell, which does the acting-user
// check, the configure gate, the credential check and the capability check
// at both paths from one closure. What is added here is the mailbox: opened
// or reused for the subject, and the driver's own errors given their status.
func (s *Server) tool(m *http.ServeMux, path string, need grant.Permission, h handler) {
	s.svc.Tool(m, path, need, func(ctx context.Context, sub string, body json.RawMessage) (any, error) {
		drv, err := s.driverFor(ctx, sub)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrNoAccount):
				return nil, err // forgotten since the shell looked; the same refusal
			case errors.Is(err, errTokenRefused):
				// The sentence sends the agent to the holder's device, where
				// the sign-in button is drawn again.
				return nil, connector.Errorf(http.StatusBadGateway, "%v", err)
			}
			return nil, connector.Errorf(http.StatusBadGateway, "the mailbox is not reachable: %v", err)
		}
		out, err := h(ctx, sub, drv, body)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrNoAccount):
				return nil, err
			case errors.Is(err, errTokenRefused):
				return nil, connector.Errorf(http.StatusBadGateway, "%v", err)
			case errors.Is(err, ews.ErrLogin):
				// Forgotten, not retried: a company's directory locks the
				// account after a few refused passwords. What the agent is
				// told is the same as after a restart, because what mends
				// it is the same: the holder's device, asked afresh.
				account := connector.AccountOf(ctx)
				_ = s.credStore().Delete(ctx, sub, account)
				s.dropConn(sub, account)
				return nil, store.ErrNoAccount
			case errors.Is(err, mail.ErrReadOnly):
				return nil, connector.Errorf(http.StatusUnprocessableEntity, "%v", err)
			case errors.Is(err, mail.ErrTooLarge):
				return nil, connector.Errorf(http.StatusRequestEntityTooLarge, "%v; tell the user, who can open it in their own mail app", err)
			case errors.Is(err, mail.ErrNotFound):
				return nil, connector.Errorf(http.StatusNotFound, "%v", err)
			case errors.Is(err, mail.ErrUnreadable):
				return nil, connector.Errorf(http.StatusUnprocessableEntity, "%v", err)
			}
			return nil, err
		}
		return out, nil
	})
}

// Handler builds the http.Handler for this server.
func (s *Server) Handler() http.Handler {
	return web.Logging(s.Routes())
}

// ---------------------------------------------------------------- tools

type listReq struct {
	Folder     string `json:"folder"`
	Limit      int    `json:"limit"`
	UnreadOnly bool   `json:"unread_only"`
	SinceDays  int    `json:"since_days"`
	Cursor     string `json:"cursor"`
}

func (r listReq) options() mail.ListOptions {
	o := mail.ListOptions{
		Folder: r.Folder, Limit: r.Limit, UnreadOnly: r.UnreadOnly, Cursor: r.Cursor,
	}
	if r.SinceDays > 0 {
		o.Since = time.Now().AddDate(0, 0, -r.SinceDays)
	}
	return o
}

func (s *Server) listMessages(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req listReq
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	page, err := drv.List(ctx, req.options())
	return cleanPage(page), err
}

type idReq struct {
	ID       string `json:"id"`
	MaxBytes int    `json:"max_bytes"`
}

func (s *Server) getMessage(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req idReq
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if req.ID == "" {
		return nil, errors.New("id is required")
	}
	m, err := drv.Get(ctx, req.ID, req.MaxBytes)
	return cleanMessage(m), err
}

func (s *Server) getThread(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req idReq
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if req.ID == "" {
		return nil, errors.New("id is required")
	}
	msgs, err := drv.Thread(ctx, req.ID, req.MaxBytes)
	if err != nil {
		return nil, err
	}
	return map[string]any{"messages": cleanMessages(msgs)}, nil
}

func (s *Server) search(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req struct {
		listReq
		Query string `json:"query"`
	}
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Query) == "" {
		return nil, errors.New("query is required")
	}
	page, err := drv.Search(ctx, req.Query, req.options())
	return cleanPage(page), err
}

func (s *Server) listSent(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req struct {
		Limit     int `json:"limit"`
		SinceDays int `json:"since_days"`
	}
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	var since time.Time
	if req.SinceDays > 0 {
		since = time.Now().AddDate(0, 0, -req.SinceDays)
	}
	msgs, err := drv.Sent(ctx, req.Limit, since)
	if err != nil {
		return nil, err
	}
	return map[string]any{"messages": cleanMessages(msgs), "count": len(msgs)}, nil
}

// labelPrefix bounds what this connector will write into someone's mailbox.
//
// The agent chooses among labels under one namespace and cannot invent a
// top-level folder, so a confused or steered run cannot reorganise a mailbox.
const labelPrefix = "Privasys/"

func (s *Server) setLabels(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req struct {
		ID     string   `json:"id"`
		Add    []string `json:"add"`
		Remove []string `json:"remove"`
	}
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if req.ID == "" {
		return nil, errors.New("id is required")
	}
	for _, l := range append(append([]string{}, req.Add...), req.Remove...) {
		if !strings.HasPrefix(l, labelPrefix) {
			return nil, fmt.Errorf("labels must start with %q; %q does not", labelPrefix, l)
		}
	}
	if err := drv.SetLabels(ctx, req.ID, req.Add, req.Remove); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) markRead(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req struct {
		ID   string `json:"id"`
		Read *bool  `json:"read"`
	}
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if req.ID == "" {
		return nil, errors.New("id is required")
	}
	read := true
	if req.Read != nil {
		read = *req.Read
	}
	if err := drv.MarkRead(ctx, req.ID, read); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) createDraft(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req struct {
		ReplyTo string   `json:"reply_to"`
		Body    string   `json:"body"`
		CC      []string `json:"cc"`
	}
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if req.ReplyTo == "" || strings.TrimSpace(req.Body) == "" {
		return nil, errors.New("reply_to and body are both required")
	}
	d := mail.Draft{ReplyTo: req.ReplyTo, Body: req.Body}
	for _, c := range req.CC {
		d.CC = append(d.CC, mail.Address{Addr: c})
	}
	ref, err := drv.CreateDraft(ctx, d)
	if err != nil {
		return nil, err
	}
	// The id is advisory and says so. A provider may recreate a draft under a
	// new id the moment its own interface touches one, so nothing should use
	// this as a durable handle: idempotence belongs to the record of which
	// THREAD was handled, kept on the user's Drive.
	return map[string]any{
		"draft": ref,
		"note":  "the draft id is advisory; identify handled conversations by thread, not by this id",
	}, nil
}

func (s *Server) deleteDraft(ctx context.Context, _ string, drv mail.Driver, body json.RawMessage) (any, error) {
	var req idReq
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	if req.ID == "" {
		return nil, errors.New("id is required")
	}
	if err := drv.DeleteDraft(ctx, req.ID); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

func (s *Server) changes(ctx context.Context, sub string, _ mail.Driver, body json.RawMessage) (any, error) {
	var req feed.Request
	if err := web.Decode(body, &req); err != nil {
		return nil, err
	}
	// Not the tools' connection: this one parks in IDLE for the whole wait.
	drv, err := s.feedDriverFor(ctx, sub)
	if err != nil {
		return nil, err
	}
	changes, cursor, err := drv.Changes(ctx, req.Since, req.Wait())
	if err != nil {
		return nil, err
	}
	return map[string]any{"changes": changes, "cursor": cursor}, nil
}

// account lists the mailboxes this assistant may use, one entry each: the
// agent names one with "account" in any other tool when there are several.
func (s *Server) account(ctx context.Context, sub string, _ json.RawMessage) (any, error) {
	out := []map[string]any{}
	for _, name := range connector.AccountsOf(ctx) {
		a, err := s.credStore().Get(ctx, sub, name)
		if err != nil {
			continue // forgotten since the shell looked: not listed
		}
		d := describe(a)
		out = append(out, map[string]any{
			"account": name, "provider": d.ProviderName, "product": d.Product,
			"host": a.Host, "own_domains": a.OwnDomains, "read_only": a.Provider == store.ProviderExchange,
		})
	}
	return map[string]any{"accounts": out}, nil
}
