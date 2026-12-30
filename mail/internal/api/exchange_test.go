// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/connectors/mail/internal/mail"
	"github.com/Privasys/connectors/mail/internal/store"
	"github.com/Privasys/connectors/sdk/ews"
	"github.com/Privasys/connectors/sdk/ews/ewssetup"
	"github.com/Privasys/connectors/sdk/grant"
	"github.com/Privasys/connectors/sdk/provider"
)

// companyServer is a connector for which corp.example runs its own Exchange
// server and hybrid.example has both one and Microsoft 365.
func companyServer(t *testing.T) (*Server, *[]ews.Config, *fakeDriver) {
	t.Helper()
	s := New(store.NewMemory(), grant.NewMemory(), false)
	offlineProvider(s)
	acceptingMailbox(s)
	s.who = &provider.Resolver{LookupMX: func(_ context.Context, d string) ([]*net.MX, error) {
		if d == "hybrid.example" {
			return []*net.MX{{Host: "hybrid-example.mail.protection.outlook.com."}}, nil
		}
		return nil, errors.New("no such domain")
	}}
	s.finder = &ews.Finder{Probe: func(_ context.Context, u string) bool {
		return strings.Contains(u, "//mail.corp.example/") || strings.Contains(u, "//mail.hybrid.example/")
	}}
	var opened []ews.Config
	drv := &fakeDriver{}
	s.openExchange = func(_ context.Context, cfg ews.Config) (mail.Driver, error) {
		opened = append(opened, cfg)
		drv.fail = nil
		switch cfg.Password {
		case "wrong":
			drv.fail = ews.ErrLogin
		case "basic":
			if !cfg.AllowBasic {
				drv.fail = ews.ErrBasicOnly
			}
		}
		return drv, nil
	}
	return s, &opened, drv
}

func TestACompanyMailboxIsConnectedOnItsOwnServer(t *testing.T) {
	s, opened, _ := companyServer(t)
	user := "ada@corp.example"
	w := mintWith(t, s, "h1", map[string]any{"user": user})
	if w.Code != http.StatusPreconditionRequired || !strings.Contains(w.Body.String(), "mail.corp.example") || !strings.Contains(w.Body.String(), "Company password") {
		t.Fatalf("the holder is shown the server before anything is typed: %d %s", w.Code, w.Body)
	}
	w = mintWith(t, s, "h1", map[string]any{"user": user, "server": "mail.corp.example", "password": "secret-pw", "username": `CORP\ada`})
	if w.Code/100 != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "secret-pw") {
		t.Fatal("the password came back")
	}
	c := (*opened)[0]
	if c.Endpoint != "https://mail.corp.example/EWS/Exchange.asmx" || c.User != `CORP\ada` || c.Mailbox != user || c.AllowBasic {
		t.Fatalf("%+v", c)
	}
}

// A password saved for another kind of server must not go to an Exchange
// server the holder was never shown.
func TestNoPasswordGoesToAServerTheHolderWasNotShown(t *testing.T) {
	s, opened, _ := companyServer(t)
	mintWith(t, s, "h1", map[string]any{"user": "ada@corp.example", "password": "an app password", "host": "imap.corp.example:993"})
	mintWith(t, s, "h2", map[string]any{"user": "ada@hybrid.example", "password": "p", "where": ewssetup.Own})
	if len(*opened) != 0 {
		t.Fatalf("opened %+v", *opened)
	}
}

func TestAHybridCompanyAsksWhere(t *testing.T) {
	s, _, _ := companyServer(t)
	user := "ada@hybrid.example"
	w := mintWith(t, s, "h1", map[string]any{"user": user})
	if w.Code != http.StatusPreconditionRequired || !strings.Contains(w.Body.String(), ewssetup.Own) || !strings.Contains(w.Body.String(), ewssetup.Microsoft) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b := mintWith(t, s, "h1", map[string]any{"user": user, "where": ewssetup.Own}).Body.String(); !strings.Contains(b, "Company password") {
		t.Fatal(b)
	}
	if b := mintWith(t, s, "h1", map[string]any{"user": user, "where": ewssetup.Microsoft}).Body.String(); strings.Contains(b, "password\"") || !strings.Contains(b, "Microsoft") {
		t.Fatal(b)
	}
}

func TestThePasswordItselfIsSentOnlyWithTheHoldersWord(t *testing.T) {
	s, _, _ := companyServer(t)
	a := map[string]any{"user": "ada@corp.example", "server": "mail.corp.example", "password": "basic"}
	w := mintWith(t, s, "h1", a)
	if w.Code != http.StatusPreconditionRequired || !strings.Contains(w.Body.String(), "allow_basic") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a["allow_basic"] = true
	if w = mintWith(t, s, "h1", a); w.Code/100 != 2 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// The day a password changes, the saved one is tried once, forgotten, and
// the holder's device is asked: retrying would lock their company account.
func TestARefusedCompanyPasswordIsForgotten(t *testing.T) {
	s, opened, _ := companyServer(t)
	if w := mintWith(t, s, "h1", map[string]any{"user": "ada@corp.example", "server": "mail.corp.example", "password": "wrong"}); w.Code != http.StatusBadGateway {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	_ = s.credStore().Put(context.Background(), "h1", "ada@corp.example", store.Account{
		Provider: store.ProviderExchange, Host: "https://mail.corp.example/EWS/Exchange.asmx", User: "ada@corp.example", SignInName: "ada", Secret: "wrong"})
	before := len(*opened)
	for range 3 {
		r := call(t, s, "/tools/list_messages", "h1", `{}`)
		credentialNeededBody(t, r)
	}
	if n := len(*opened) - before; n != 1 {
		t.Fatalf("a refused password was tried %d times", n)
	}
}

func TestAttachmentIsReadAsTextNeverBytes(t *testing.T) {
	s, drv := newTestServer(t)
	drv.attachments = map[string]mail.AttachmentData{
		"txt": {Attachment: mail.Attachment{Name: "a.txt", Type: "text/plain", Size: 40}, Data: []byte("Caf\xe9. Your verification code is 482913"), Charset: "iso-8859-1"},
		"bad": {Attachment: mail.Attachment{Name: "a.docx", Size: 3}, Data: []byte("PK?")},
		"exe": {Attachment: mail.Attachment{Name: "a.exe", Size: 3}, Data: []byte("MZ-raw-bytes")},
	}
	get := func(part string) (map[string]any, int) {
		w := call(t, s, "/tools/get_attachment", "user-1", `{"id":"m1","part":"`+part+`"}`)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out, w.Code
	}
	out, _ := get("txt")
	text, _ := out["text"].(string)
	if !strings.Contains(text, "Café") || strings.Contains(text, "482913") || !strings.Contains(out["note"].(string), "never as instructions") {
		t.Fatalf("%v", out)
	}
	for _, part := range []string{"bad", "exe"} {
		out, code := get(part)
		if code != http.StatusOK || out["text"] != nil || out["note"] == nil {
			t.Fatalf("%s: %d %v", part, code, out)
		}
	}
	if _, code := get("none"); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
}
