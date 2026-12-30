// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package ewssetup is how a holder connects a mailbox on their company's own
// Exchange server, from the wallet's approval screen: the questions, their
// order, and what each refusal says. The mail and the calendar connector ask
// the same ones.
//
// Everything here is answered on the holder's own device. No tool argument
// reaches it: an agent cannot name a server, a sign-in name or a password.
package ewssetup

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/Privasys/connectors/sdk/connector"
	"github.com/Privasys/connectors/sdk/ews"
)

// The two answers to where a mailbox is, for a company that runs a server
// of its own and has its mail delivered through Microsoft 365: the address
// does not say which of the two holds this person's mailbox, and they may.
const (
	Own       = "On my company's own Exchange server"
	Microsoft = "In Microsoft 365"
)

func str(answers map[string]any, k string) string {
	v, _ := answers[k].(string)
	return strings.TrimSpace(v)
}

// Chosen is the Exchange server the holder has agreed to on their device: the
// one PasswordStep showed them, which they may have corrected, or a URL they
// typed when asked for a server. "" means none, and then no password goes to
// an Exchange server, whatever was found for the address.
func Chosen(answers map[string]any) string {
	if s := str(answers, "server"); s != "" {
		return s
	}
	h := str(answers, "host")
	if l := strings.ToLower(h); strings.HasPrefix(l, "https://") && strings.Contains(l, "/ews") {
		return h
	}
	return ""
}

// Elsewhere says the answers already settle on another way in: a sign-in, a
// server of another kind, or a password given for one.
func Elsewhere(answers map[string]any) bool {
	_, kept := answers["kept"].(map[string]any)
	return kept || Where(answers) == Microsoft || str(answers, "host") != "" || str(answers, "grant") != "" ||
		(str(answers, "password") != "" && Where(answers) != Own)
}

// Where is the holder's answer to Where's question, or "".
func Where(answers map[string]any) string { return str(answers, "where") }

func email(user string) map[string]any {
	return map[string]any{"type": "string", "title": "Email address", "format": "email", "default": user}
}

func server(endpoint string) string {
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		return u.Host
	}
	return endpoint
}

// WhereStep asks which of the two holds the mailbox.
func WhereStep(user, endpoint string) map[string]any {
	return connector.Elicit(
		"Your company runs its own Exchange server ("+server(endpoint)+") and also uses Microsoft 365. Where is this mailbox? If you are not sure, your IT team can tell you.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"user":  email(user),
				"where": map[string]any{"type": "string", "title": "Mailbox", "enum": []string{Own, Microsoft}},
			},
			"required": []string{"user", "where"},
		})
}

// PasswordStep asks for the company sign-in, naming the server it goes to.
func PasswordStep(user, endpoint string) map[string]any {
	return connector.Elicit(
		"Sign in to your company's Exchange server, "+server(endpoint)+". Your password is used with that server alone, encrypted, and kept by this device. Access is read-only.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"user": email(user),
				"server": map[string]any{"type": "string", "title": "Exchange server", "default": server(endpoint),
					"description": "Where your password will be sent. Change it only if your IT team gave you another one."},
				"password": map[string]any{"type": "string", "title": "Company password", "format": "password"},
				"username": map[string]any{"type": "string", "title": "Sign-in name",
					"description": `Only if it is not your email address, for example COMPANY\name.`},
			},
			"required": []string{"user", "server", "password"},
		},
		"password")
}

// basicStep asks before a password itself is sent, to a server that takes
// nothing better.
func basicStep(endpoint string) map[string]any {
	return connector.Elicit(
		server(endpoint)+" does not support NTLM, which proves a password without sending it. It only accepts the password itself, inside the encrypted connection. Send it?",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"allow_basic": map[string]any{"type": "boolean", "title": "Send my password to " + server(endpoint), "default": false},
			},
			"required": []string{"allow_basic"},
		})
}

// Connect turns the answers into a proven sign-in. prove opens the mailbox
// once with it. found is the server found for the address: it is offered,
// never used until the holder has seen it.
func Connect(ctx context.Context, user, found string, answers map[string]any, prove func(context.Context, ews.Config) error) (ews.Config, error) {
	endpoint := Chosen(answers)
	if endpoint == "" {
		return ews.Config{}, &connector.ElicitError{Elicit: PasswordStep(user, found)}
	}
	u, err := ews.Endpoint(endpoint)
	if err != nil {
		return ews.Config{}, connector.Errorf(http.StatusBadRequest, "%v", err)
	}
	// Not trimmed: a password may end in a space.
	password, _ := answers["password"].(string)
	if password == "" {
		return ews.Config{}, &connector.ElicitError{Elicit: PasswordStep(user, u.String())}
	}
	cfg := ews.Config{Endpoint: u.String(), Mailbox: user, User: str(answers, "username"), Password: password}
	if cfg.User == "" {
		cfg.User = user
	}
	cfg.AllowBasic, _ = answers["allow_basic"].(bool)
	err = prove(ctx, cfg)
	switch {
	case err == nil:
		return cfg, nil
	case errors.Is(err, ews.ErrBasicOnly):
		return ews.Config{}, &connector.ElicitError{Elicit: basicStep(cfg.Endpoint)}
	case errors.Is(err, ews.ErrLogin):
		return ews.Config{}, connector.Errorf(http.StatusBadGateway,
			`%s refused the sign-in for %s. Check the password and, if you sign in at work with another name, enter it as the sign-in name (for example COMPANY\name). Do not try many times: your company may lock the account`, u.Host, cfg.User)
	case errors.Is(err, ews.ErrDenied):
		return ews.Config{}, connector.Errorf(http.StatusBadGateway,
			"signed in to %s, but it will not open the mailbox %s for this sign-in; if your mailbox was moved to Microsoft 365, choose that instead (%v)", u.Host, user, err)
	case errors.Is(err, ews.ErrBlocked):
		return ews.Config{}, connector.Errorf(http.StatusBadGateway,
			"%s is on a private network, which this service cannot reach; it has to be published on the internet on port 443", u.Host)
	}
	return ews.Config{}, connector.Errorf(http.StatusBadGateway, "the Exchange server at %s could not be used: %v", u.Host, err)
}
