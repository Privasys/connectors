// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Privasys/connectors/sdk/caller"
	"github.com/Privasys/connectors/sdk/credential"
	"github.com/Privasys/connectors/sdk/grant"
	"github.com/Privasys/connectors/sdk/web"
)

// A holder may connect several accounts of one kind here: a personal and a
// work mailbox, two calendars. Each is one credential (credential.Store) and
// each app's access to it is one grant (grant.Grant.Account). An account is
// named by the holder, on their own device, when they connect it; a tool call
// names which one it acts on with the "account" argument the shell adds to
// every tool, and the shell resolves it before the connector's code runs.
//
// Never a default. When an app may use several of a holder's accounts and a
// call names none, the answer lists them and asks: which of a person's
// mailboxes an agent reads is not something to guess.

type accountCtx struct{}

// AccountOf is the account a tool call acts on, resolved by the shell before
// the handler runs (see Tool). Connector code keys everything it opens on
// (subject, AccountOf(ctx)). "" only outside a tool call.
func AccountOf(ctx context.Context) string {
	a, _ := ctx.Value(accountCtx{}).(string)
	return a
}

type accountsCtx struct{}

// AccountsOf is every account a ToolOverAccounts call may cover: the holder's
// accounts this app is approved for, sorted.
func AccountsOf(ctx context.Context) []string {
	a, _ := ctx.Value(accountsCtx{}).([]string)
	return a
}

// usableAccounts is what resolveAccount chooses among: the accounts this app
// is approved for (or, with grants off in development, every one held).
func (s *Service[T]) usableAccounts(r *http.Request, sub string) []string {
	if !s.o.RequireGrant {
		return s.Credentials().Accounts(r.Context(), sub)
	}
	var out []string
	for _, g := range s.Grants().ForApp(r.Context(), sub, caller.App(r)) {
		out = append(out, g.Account)
	}
	return out
}

// WithAccount is how the shell hands the resolved account to a handler, and
// how a connector's own code (a test, a background refresh) names one.
func WithAccount(ctx context.Context, account string) context.Context {
	return context.WithValue(ctx, accountCtx{}, credential.Account(account))
}

// Description is what a connector says about one connected account, for the
// holder's wallet to group by and the harness to show: who hosts it and which
// of their products it is. The service declares it; the wallet never names a
// product itself.
type Description struct {
	ProviderID   string // "google", "microsoft", "zoom", or the domain for "other"
	ProviderName string // "Google"
	Product      string // "Gmail"
}

// requestedAccount reads the optional "account" argument from a tool call.
func requestedAccount(body []byte) string {
	var a struct {
		Account string `json:"account"`
	}
	_ = json.Unmarshal(body, &a)
	return credential.Account(a.Account)
}

// resolveAccount decides which of the holder's accounts a call acts on, or
// the refusal that says why none. The order preserves what the refusals mean:
// "revoked" when the holder withdrew it, "ask their device" only when nothing
// of theirs is in memory (a restart), "not approved" when the account is here
// but this app may not use it, and "which one?" when it may use several.
func (s *Service[T]) resolveAccount(r *http.Request, sub, requested string) (string, func(http.ResponseWriter)) {
	ctx := r.Context()
	app := caller.App(r)
	var usable []string
	if s.o.RequireGrant {
		if app == "" {
			return "", func(w http.ResponseWriter) {
				web.WriteErr(w, http.StatusForbidden, "this call arrives with no verified calling app; the runtime must vouch for one")
			}
		}
		for _, g := range s.Grants().ForApp(ctx, sub, app) {
			usable = append(usable, g.Account)
		}
	} else {
		usable = s.Credentials().Accounts(ctx, sub)
	}
	held := s.Credentials().Accounts(ctx, sub)

	if requested != "" {
		for _, a := range usable {
			if a == requested {
				return a, nil
			}
		}
		switch {
		case app != "" && s.Grants().Revoked(ctx, sub, app, requested):
			return "", func(w http.ResponseWriter) { s.RevokedRefusal(w, requested) }
		case s.o.RequireGrant && s.expired(r, sub, app, requested):
			return "", func(w http.ResponseWriter) { s.expiredRefusal(w, requested) }
		case len(held) == 0 && len(usable) == 0:
			return "", func(w http.ResponseWriter) { s.CredentialNeeded(w, requested) }
		}
		return "", func(w http.ResponseWriter) { s.notApproved(w, requested, usable) }
	}

	switch len(usable) {
	case 1:
		return usable[0], nil
	case 0:
		switch {
		case app != "" && s.Grants().Revoked(ctx, sub, app, ""):
			return "", func(w http.ResponseWriter) { s.RevokedRefusal(w, "") }
		case len(held) == 0:
			return "", func(w http.ResponseWriter) { s.CredentialNeeded(w, "") }
		}
		// An approval that lapsed, over one of the accounts held here, is
		// renewed on the device rather than approved anew.
		if s.o.RequireGrant {
			for _, a := range held {
				if s.expired(r, sub, app, a) {
					return "", func(w http.ResponseWriter) { s.expiredRefusal(w, a) }
				}
			}
		}
		return "", func(w http.ResponseWriter) { s.notApproved(w, "", nil) }
	}
	return "", func(w http.ResponseWriter) { s.ambiguous(w, usable) }
}

// ambiguous is the answer when the app may use several of the holder's
// accounts and the call named none. The list is the holder's own accounts
// that this app was approved for, and nothing else.
func (s *Service[T]) ambiguous(w http.ResponseWriter, accounts []string) {
	web.WriteJSON(w, http.StatusConflict, map[string]any{
		"error": "the user has several " + s.o.Resource + " accounts connected for this assistant (" + strings.Join(accounts, ", ") +
			"). Call again with \"account\" set to the one this is about; if it is not clear which, ask the user",
		"accounts": accounts,
	})
}

// expired says this app's approval over this account exists and lapsed.
func (s *Service[T]) expired(r *http.Request, sub, app, account string) bool {
	_, err := s.Grants().Find(r.Context(), sub, app, account)
	return errors.Is(err, grant.ErrExpired)
}

// expiredRefusal asks for the approval to be renewed, on the device.
func (s *Service[T]) expiredRefusal(w http.ResponseWriter, account string) {
	web.WriteErr(w, http.StatusForbidden, "the user's approval for this assistant to use their "+s.o.Resource+" "+account+
		" has expired. Ask them whether to renew it; if they agree, call request_access for their "+s.o.Kind+" resource again, "+
		"and they approve it on their device")
}

// notApproved is the refusal for an account this app may not use: never
// connected here for it, or connected for another app only.
func (s *Service[T]) notApproved(w http.ResponseWriter, account string, usable []string) {
	what := "their " + s.o.Resource
	if account != "" {
		what += " " + account
	}
	msg := "the user has not approved this assistant's access to " + what + ", " +
		"and NOTHING has been sent to their device yet: only request_access sends the approval request. " +
		"If the user asked you to use " + what + ", that is their agreement: call request_access for their " +
		s.o.Kind + " resource now, then tell them to approve it on their device. Otherwise ask whether they want to connect it " +
		"first. Never tell them to approve anything before request_access has been called. Never ask for a password " +
		"yourself: their device asks for the " + s.o.Resource + " details on the approval screen if it needs them"
	if len(usable) > 0 {
		msg += ". Already approved for this assistant: " + strings.Join(usable, ", ")
	}
	body := map[string]any{"error": msg}
	if account != "" {
		body["account"] = account
	}
	web.WriteJSON(w, http.StatusForbidden, body)
}
