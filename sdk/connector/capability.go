// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Privasys/connectors/sdk/caller"
	"github.com/Privasys/connectors/sdk/configure"
	"github.com/Privasys/connectors/sdk/credential"
	"github.com/Privasys/connectors/sdk/grant"
	"github.com/Privasys/connectors/sdk/web"
)

// Authorise checks that this app may do this to this holder's resource.
//
// Two separate questions, and conflating them is how a service ends up
// enforcing less than it displayed: is there a live capability at all, and
// does it carry the permission this call needs.
//
// It is asked only once the holder's credential is known to be in memory:
// the tool wrapper answers "no credential" first (see CredentialNeeded),
// because after a restart both the credential and the capability are gone
// and the holder's device must be asked afresh, which is a different
// instruction to the agent than "ask the user to approve".
func (s *Service[T]) Authorise(r *http.Request, sub, account string, need grant.Permission) error {
	if !s.o.RequireGrant {
		return nil
	}
	app := caller.App(r)
	if app == "" {
		return errors.New(noCallingApp)
	}
	g, err := s.Grants().Find(r.Context(), sub, app, account)
	if err != nil {
		// Written for the agent that relays them: what is missing, what the
		// user does about it, and where. Access to a resource of this kind
		// is the user's to approve, on their device.
		switch {
		case errors.Is(err, grant.ErrExpired):
			return errors.New("the user's approval for this assistant to use their " + s.o.Resource + " has expired. " +
				"Ask them whether to renew it; if they agree, call request_access for their " + s.o.Kind + " resource again, " +
				"and they approve it on their device")
		case errors.Is(err, grant.ErrNoGrant) && s.Grants().Revoked(r.Context(), sub, app, account):
			return ErrRevoked
		case errors.Is(err, grant.ErrNoGrant):
			// "Nothing has been sent" is the load-bearing sentence. Told
			// only to ask first, a model announced an approval as if it were
			// already on the user's phone, and when the user said nothing
			// had arrived it invented steps instead of calling
			// request_access (dev, 2026-09-27). If the user asked for the
			// resource by name, that request already is their agreement.
			return errors.New("the user has not approved this assistant's access to their " + s.o.Resource + ", " +
				"and NOTHING has been sent to their device yet: only request_access sends the approval request. " +
				"If the user asked you to use their " + s.o.Resource + ", that is their agreement: call request_access for their " +
				s.o.Kind + " resource now, then tell them to approve it on their device. Otherwise ask whether they want to connect it " +
				"first. Never tell them to approve anything before request_access has been called. Never ask for a password " +
				"yourself: their device asks for the " + s.o.Resource + " details on the approval screen if it needs them")
		}
		return err
	}
	if !g.Allows(need) {
		return errors.New("the holder approved " + permsText(g.Permissions) +
			" for this app, which does not cover this")
	}
	return nil
}

// ErrRevoked is the holder having withdrawn this app's access.
var ErrRevoked = errors.New("the holder revoked this app's access")

// RevokedRefusal answers a call after the holder revoked this app's access.
// Deliberately NOT needs_holder: the holder has already answered, and an
// agent or a routine that asked their device again would be asking the
// question they just said no to. On dev, a routine did exactly that the
// moment the holder disconnected their mailbox (2026-09-28). The flag
// "revoked" lets a harness stop without parsing the sentence.
func (s *Service[T]) RevokedRefusal(w http.ResponseWriter, account string) {
	what := "their " + s.o.Resource
	if account != "" {
		what += " " + account
	}
	body := map[string]any{
		"error": "the user revoked this assistant's access to " + what + ". Do not call request_access for it " +
			"and do not ask them to reconnect it unless they ask you to; if a task needs it, tell them it is disconnected",
		"revoked": true,
	}
	if account != "" {
		body["account"] = account
	}
	web.WriteJSON(w, http.StatusForbidden, body)
}

// CredentialNeeded is the one refusal every tool call and the change feed
// give when the holder's credential is not in this process's memory. The
// body carries two flags beside the sentence so a harness can act on it
// without parsing prose: credential_needed says what is missing, and
// needs_holder says only the holder's device can supply it.
//
// The sentence is written for the agent that relays it. The important part
// is ask_again: the device's own record may still say this service is
// approved, and a plain request_access would then return "already approved"
// and change nothing. Only ask_again makes the device ask afresh, at which
// point it sends the details it kept, or asks the holder for them, on the
// approval screen. Never a retry loop, never a page to visit.
func (s *Service[T]) CredentialNeeded(w http.ResponseWriter, account string) {
	what := "the user's " + s.o.Resource + " details"
	if account != "" {
		what += " for " + account
	}
	body := map[string]any{
		"error": what + " are not in this service's memory: it keeps none at rest, they are on the user's device. " +
			"Ask the user, then call request_access for their " + s.o.Kind + " resource WITH ask_again true, " +
			"because their device's record may still say approved and only ask_again makes it ask afresh; " +
			"their device then sends the saved details, or asks for them, on the approval screen",
		"credential_needed": true,
		"needs_holder":      true,
	}
	// Which account, when one was named, so the ask that follows re-supplies
	// that one.
	if account != "" {
		body["account"] = account
	}
	web.WriteJSON(w, http.StatusForbidden, body)
}

// noCallingApp refuses a call whose peer the runtime did not vouch for.
const noCallingApp = "this call arrives with no verified calling app; the runtime must vouch for one"

// capabilityGone answers a call that names a capability this service does
// not hold for the calling app: after a restart, that is every one of them.
//
// The agent has to know what to call. Told only to "ask the holder's device
// again", one offered the user four invented repair steps instead
// (2026-12-30), and a plain request_access would have said "already
// approved". So the sentence names the call, its arguments and who agrees
// first, and needs_holder lets a harness act without reading it.
func (s *Service[T]) capabilityGone(w http.ResponseWriter) {
	web.WriteJSON(w, http.StatusForbidden, map[string]any{
		"error": "this service no longer holds the user's approval for this assistant to use their " + s.o.Resource + ": " +
			"it keeps approvals in memory only, and a restart forgets them. Nothing is wrong with the user's app or account, " +
			"so do not suggest restarting, updating or changing settings. Offer to send the approval request again, and if they agree " +
			"(asking you to use their " + s.o.Resource + " is agreement), call request_access for their " + s.o.Kind +
			" resource WITH ask_again true: their device's record still says approved, so without ask_again nothing is sent. " +
			"Then tell them to approve it on their device, and retry this call once they have",
		"needs_holder": true,
	})
}

func permsText(ps []grant.Permission) string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, string(p))
	}
	return strings.Join(out, " and ")
}

// ---------------------------------------------------------------- endpoints

// View is one capability as its holder sees it. Same shape Drive returns,
// because the wallet reads one shape.
type View struct {
	CapabilityID  string   `json:"capability_id"`
	Kind          string   `json:"kind"`
	Permissions   []string `json:"permissions"`
	ResourceLabel string   `json:"resource_label,omitempty"`
	SubjectAppID  string   `json:"subject_app_id"`
	CreatedUnix   int64    `json:"created_unix"`
	ExpiresUnix   int64    `json:"expires_unix,omitempty"`
	// Which account, and what the connector says it is, for the wallet to
	// group by (Description). Absent on a grant that names no account.
	Account    string `json:"account,omitempty"`
	ProviderID string `json:"provider_id,omitempty"`
	Provider   string `json:"provider,omitempty"`
	Product    string `json:"product,omitempty"`
	Category   string `json:"category,omitempty"`
}

func viewOf(g grant.Grant, kind, label string) View {
	perms := make([]string, 0, len(g.Permissions))
	for _, p := range g.Permissions {
		perms = append(perms, string(p))
	}
	return View{
		CapabilityID: g.ID,
		Kind:         kind,
		Permissions:  perms,
		// What the capability is over, which is what the holder's wallet
		// showed them when they approved it.
		ResourceLabel: label,
		SubjectAppID:  g.Subject,
		CreatedUnix:   g.IssuedAt.Unix(),
		ExpiresUnix:   g.ExpiresAt.Unix(),
		Account:       g.Account,
	}
}

const notAHolder = "this call is not authenticated as a holder"

// describe is what the holder connected as this account, advisory, for the
// wallet's rows: its label and what the connector says it is. A holder with
// no credential in memory can still have capabilities in flight, so its
// absence is not an error; the account itself is the label then.
func (s *Service[T]) describe(ctx context.Context, sub, account string) (string, Description) {
	cred, err := s.Credentials().Get(ctx, sub, account)
	if err != nil {
		return account, Description{}
	}
	label := account
	if s.o.Label != nil {
		if l := s.o.Label(cred); l != "" {
			label = l
		}
	}
	var d Description
	if s.o.Describe != nil {
		d = s.o.Describe(cred)
	}
	return label, d
}

// declare fills what a View says about one account.
func (s *Service[T]) declare(v *View, d Description) {
	v.ProviderID, v.Provider, v.Product, v.Category = d.ProviderID, d.ProviderName, d.Product, s.o.Category
}

// capabilityRoutes are the holder-facing surface: what the wallet calls to
// mint, to read what the holder must answer, and to see and end what they
// approved, from the device they approved it on.
//
// `GET /v1/capabilities` and `DELETE /v1/capabilities/{id}` are the shared
// contract every resource service implements, so a wallet that learns them
// once can show and end a capability anywhere. `GET /v1/apps` and
// `DELETE /v1/grants/{id}` are the mail connector's older names for the same
// list and revoke, kept over the same store.
func (s *Service[T]) capabilityRoutes(m *http.ServeMux) {
	// POST /v1/capabilities is the WALLET's call, made as the holder after it
	// has verified this service's attestation and the requesting app's. The
	// holder is therefore whoever authenticated, and is never read from the
	// body: that is the one thing this endpoint must not accept being told.
	m.HandleFunc("POST /v1/capabilities", s.mint)

	// What this service needs from the holder before a capability can exist:
	// read by the holder's wallet, mid-approval of another app, so the
	// credential is connected on the approval screen itself and makes one
	// attested hop, phone to this enclave: the question, what to approve
	// first (Options.Prerequisites), and the accounts already connected here,
	// so the wallet can show which one the holder is giving. Also open to a
	// verified peer app relaying it, which is told the same thing whatever
	// the holder has connected: an app must not learn it from here.
	m.HandleFunc("GET /v1/capabilities/setup", func(w http.ResponseWriter, r *http.Request) {
		sub := s.Holder(r)
		isHolder := sub != ""
		if !isHolder {
			sub = strings.TrimSpace(r.URL.Query().Get("subject"))
			if sub == "" || caller.App(r) == "" {
				web.WriteErr(w, http.StatusUnauthorized, "this call is not authenticated as a holder or a verified app")
				return
			}
		}
		if kind := r.URL.Query().Get("kind"); kind != "" && kind != s.o.Kind {
			web.WriteErr(w, http.StatusNotFound, "this service issues "+s.o.Kind+", not "+kind)
			return
		}
		if !s.Configured() {
			web.WriteErr(w, http.StatusServiceUnavailable, configure.ErrNotConfigured.Error())
			return
		}
		out := s.question(r, nil)
		out["needed"] = true
		if isHolder {
			held := s.Credentials().Accounts(r.Context(), sub)
			// Nothing is needed when the holder's wallet names an account
			// that is already in memory: its address is the whole answer.
			if want := credential.Account(r.URL.Query().Get("account")); want != "" && slices.Contains(held, want) {
				web.WriteJSON(w, http.StatusOK, map[string]any{"needed": false})
				return
			}
			out["accounts"] = s.heldAccounts(r.Context(), sub, held)
		}
		prerequisites := []map[string]string{}
		if s.o.Prerequisites != nil {
			if listed := s.o.Prerequisites(r, sub); len(listed) > 0 {
				prerequisites = listed
			}
		}
		out["prerequisites"] = prerequisites
		web.WriteJSON(w, http.StatusOK, out)
	})

	m.HandleFunc("GET /v1/capabilities", func(w http.ResponseWriter, r *http.Request) {
		sub := s.Holder(r)
		if sub == "" {
			web.WriteErr(w, http.StatusUnauthorized, notAHolder)
			return
		}
		list, err := s.Grants().List(r.Context(), sub)
		if err != nil {
			web.WriteErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		now := time.Now()
		out := make([]View, 0, len(list))
		for _, g := range list {
			if !g.Live(now) {
				continue
			}
			label, d := s.describe(r.Context(), sub, g.Account)
			v := viewOf(g, s.o.Kind, label)
			s.declare(&v, d)
			out = append(out, v)
		}
		web.WriteJSON(w, http.StatusOK, map[string]any{"capabilities": out})
	})

	// The holder's own revoke. Enforcement and revocation belong next to the
	// data, so this is the button that actually removes access rather than a
	// request to be honoured elsewhere. 410 for one this holder already
	// revoked (a wallet that retried), 404 for one that is not theirs, which
	// is deliberately the same answer as "never existed".
	m.HandleFunc("DELETE /v1/capabilities/{id}", func(w http.ResponseWriter, r *http.Request) {
		sub := s.Holder(r)
		if sub == "" {
			web.WriteErr(w, http.StatusUnauthorized, notAHolder)
			return
		}
		g, err := s.Grants().Revoke(r.Context(), sub, r.PathValue("id"))
		if err != nil {
			switch {
			case errors.Is(err, grant.ErrGone):
				web.WriteErr(w, http.StatusGone, "this capability was already revoked")
			case errors.Is(err, grant.ErrNoGrant):
				web.WriteErr(w, http.StatusNotFound, "no such capability for this holder")
			default:
				web.WriteErr(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		s.DropCredentialIfUnused(r.Context(), sub, g.Account)
		w.WriteHeader(http.StatusNoContent)
	})

	// The older list.
	m.HandleFunc("GET /v1/apps", func(w http.ResponseWriter, r *http.Request) {
		sub := s.Holder(r)
		if sub == "" {
			web.WriteErr(w, http.StatusUnauthorized, notAHolder)
			return
		}
		list, err := s.Grants().List(r.Context(), sub)
		if err != nil {
			web.WriteErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []grant.Grant{}
		}
		web.WriteJSON(w, http.StatusOK, map[string]any{"apps": list})
	})

	// The older spelling of the revoke. Same store, same consequence: with
	// the last capability go the credential and whatever was opened with it.
	m.HandleFunc("DELETE /v1/grants/{id}", func(w http.ResponseWriter, r *http.Request) {
		sub := s.Holder(r)
		if sub == "" {
			web.WriteErr(w, http.StatusUnauthorized, notAHolder)
			return
		}
		g, err := s.Grants().Revoke(r.Context(), sub, r.PathValue("id"))
		if err != nil {
			if errors.Is(err, grant.ErrNoGrant) || errors.Is(err, grant.ErrGone) {
				web.WriteErr(w, http.StatusNotFound, "no such capability for this holder")
				return
			}
			web.WriteErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.DropCredentialIfUnused(r.Context(), sub, g.Account)
		web.WriteJSON(w, http.StatusOK, map[string]bool{"revoked": true})
	})
}

// HeldAccount is one account the holder has connected here, as their wallet
// shows it on the approval screen.
type HeldAccount struct {
	Account  string `json:"account"`
	Provider string `json:"provider"`
	Product  string `json:"product"`
	// Setup is what the wallet sends as the mint's setup to approve this
	// account: the address alone, which every Setup.Connect accepts for an
	// account it holds. The wallet need not know the field's name.
	Setup map[string]string `json:"setup"`
}

func (s *Service[T]) heldAccounts(ctx context.Context, sub string, held []string) []HeldAccount {
	out := make([]HeldAccount, 0, len(held))
	for _, a := range held {
		_, d := s.describe(ctx, sub, a)
		out = append(out, HeldAccount{Account: a, Provider: d.ProviderName, Product: d.Product, Setup: map[string]string{"user": a}})
	}
	return out
}

// question asks the connector what the wallet must draw. A connector without
// a Setup has nothing to ask, which is only right in a test.
func (s *Service[T]) question(r *http.Request, answers map[string]any) map[string]any {
	if s.o.Setup == nil {
		return Elicit("Connect your "+s.o.Resource+".", map[string]any{"type": "object", "properties": map[string]any{}})
	}
	return s.o.Setup.Question(r, answers)
}

// mint connects the credential from the wallet's answers, if any, and mints
// the capability over it, all on the one tap.
func (s *Service[T]) mint(w http.ResponseWriter, r *http.Request) {
	sub := s.Holder(r)
	if sub == "" {
		web.WriteErr(w, http.StatusUnauthorized, notAHolder)
		return
	}
	body, err := web.ReadLimited(r, 64<<10)
	if err != nil {
		web.WriteErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req grant.Request
	if err := json.Unmarshal(body, &req); err != nil {
		web.WriteErr(w, http.StatusBadRequest, "malformed capability request")
		return
	}
	subject, perms, err := req.Validate(time.Now(), s.o.Kind)
	if err != nil {
		web.WriteErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.Configured() {
		web.WriteErr(w, http.StatusServiceUnavailable, configure.ErrNotConfigured.Error())
		return
	}

	// The holder's answers from the wallet's approval screen: connect first,
	// on the same tap, and only then mint. A 428 or a 502 here is rendered by
	// the wallet as one more question or as the provider's refusal, fields
	// kept editable. The wallet sends the answers it kept without being asked
	// after a restart here, so this branch is also how a credential comes
	// back into memory.
	//
	// Which account the capability covers comes from the holder's answers and
	// nothing else. Not from the requesting app's request: an app naming the
	// mailbox it gets is the thing grant.Request.Validate exists to refuse.
	// And not from there being only one account here: a phone that kept no
	// details would approve it without its holder seeing which it is.
	var keep map[string]any
	account := ""
	if len(req.Setup) > 0 && s.o.Setup != nil {
		account, keep, err = s.o.Setup.Connect(r, sub, req.Setup)
		if err != nil {
			var ask *ElicitError
			var typed *Error
			switch {
			case errors.As(err, &ask):
				web.WriteJSON(w, http.StatusPreconditionRequired, map[string]any{"elicit": ask.Elicit})
			case errors.As(err, &typed):
				web.WriteErr(w, typed.Status, typed.Message)
			default:
				web.WriteErr(w, http.StatusBadGateway, err.Error())
			}
			return
		}
	}

	if account != "" {
		_, err = s.Credentials().Get(r.Context(), sub, account)
	}
	// Approving access to a credential that is not in memory would mint a
	// capability over nothing and read, on the holder's screen, as though it
	// had worked. The answer is the question instead, so the holder connects
	// on this same screen, or says which account: its first step is the
	// address.
	if account == "" || errors.Is(err, credential.ErrNone) {
		web.WriteJSON(w, http.StatusPreconditionRequired, map[string]any{"elicit": s.question(r, req.Setup)})
		return
	}
	if err != nil {
		log.Printf("[capabilities] mint for holder %.8s… by %s: no usable credential: %v", sub, subject, err)
		web.WriteErr(w, http.StatusInternalServerError, s.recordError(err))
		return
	}
	g, err := s.Grants().Mint(r.Context(), sub, grant.Grant{
		Subject:     subject,
		Account:     account,
		Permissions: perms,
		ExpiresAt:   time.Unix(req.ExpiresUnix, 0),
	})
	if err != nil {
		web.WriteErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	label, d := s.describe(r.Context(), sub, account)
	// service_result is opaque to the wallet and forwarded verbatim to the
	// app, which is how the app learns its coordinates without the wallet
	// holding them as meaningful values. Deliberately says which account was
	// approved and nothing else about it.
	//
	// keep is where this service hands the wallet something to hold for it
	// and send back with the next mint: an OAuth refresh token, which the
	// holder never typed and their device would otherwise not have. A
	// credential the holder typed is already on their device, so a connector
	// keeps nothing for those and the field is absent.
	out := map[string]any{
		"capability_id": g.ID,
		"nonce":         req.Nonce,
		"expires_unix":  g.ExpiresAt.Unix(),
		// Flat strings, as it always was: the app's runtime records this
		// verbatim, and the wallet groups its rows by provider, product and
		// account from it (the service declares; the wallet never names a
		// product itself).
		"service_result": map[string]string{
			"account":     label,
			"kind":        s.o.Kind,
			"provider_id": d.ProviderID,
			"provider":    d.ProviderName,
			"product":     d.Product,
			"category":    s.o.Category,
		},
	}
	if len(keep) > 0 {
		out["keep"] = keep
	}
	web.WriteJSON(w, http.StatusOK, out)
}

// DropCredentialIfUnused forgets the holder's credential, and tells the
// connector to close what it opened with it, once nothing is authorised to
// use it any more.
//
// This is the promise the wallet makes on the holder's behalf when it says the
// service destroys its copy, and it is why revocation cannot be a local flag in
// the wallet: only this service can honour it. The credential lives only in
// this process's memory, so forgetting it here is the whole of the promise.
//
// Conditioned on the LAST capability going, not on any of them. The credential
// belongs to the holder and serves every app they approved, so destroying it
// while another app still holds a live capability would break access the holder
// did not withdraw. When the last one goes there is nothing left that may use
// it, and keeping it would mean holding a credential nobody is authorised
// against.
//
// Per account: another account of the same holder, and the apps that use it,
// are untouched.
func (s *Service[T]) DropCredentialIfUnused(ctx context.Context, sub, account string) {
	remaining, err := s.Grants().List(ctx, sub)
	if err != nil {
		log.Printf("[capabilities] holder %.8s…: cannot tell whether the %s credential is still in use: %v", sub, s.o.Resource, err)
		return
	}
	account = credential.Account(account)
	now := time.Now()
	for _, g := range remaining {
		if g.Live(now) && g.Account == account {
			return
		}
	}
	if account == "" {
		// A grant from before accounts names none: the holder's only one.
		if held := s.Credentials().Accounts(ctx, sub); len(held) == 1 {
			account = held[0]
		}
	}
	if err := s.Credentials().Delete(ctx, sub, account); err != nil {
		// The capability IS revoked and the app can no longer use it, so this
		// is not reported to the holder as a failure. It is logged because a
		// credential that outlives every grant over it is exactly the thing
		// this function exists to prevent.
		log.Printf("[capabilities] holder %.8s…: last capability revoked but the %s credential could not be dropped: %v", sub, s.o.Resource, err)
		return
	}
	if s.o.OnForget != nil {
		s.o.OnForget(sub, account)
	}
	log.Printf("[capabilities] holder %.8s…: last capability over one %s account revoked, its credential forgotten and its connections closed", sub, s.o.Resource)
}
