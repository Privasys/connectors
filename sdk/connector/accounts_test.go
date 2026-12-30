// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package connector

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/connectors/sdk/caller"
	"github.com/Privasys/connectors/sdk/grant"
	"github.com/Privasys/connectors/sdk/mcp"
)

// which is a tool that answers with the account the shell resolved for it.
func (r *rig) which() {
	r.svc.Tool(r.mux, "/tools/which", grant.Read, func(ctx context.Context, _ string, _ json.RawMessage) (any, error) {
		return map[string]string{"account": AccountOf(ctx)}, nil
	})
}

// mintAccount connects an account on the wallet's screen and approves testApp
// over it, as the wallet does in one tap, and returns the capability id.
func (r *rig) mintAccount(t *testing.T, sub, user string) string {
	t.Helper()
	w := r.do(http.MethodPost, "/v1/capabilities", asHolder(sub), mintBody([]string{"read"}, map[string]any{"user": user, "password": "pw"}))
	if w.Code != http.StatusOK {
		t.Fatalf("mint of %s: %d %s", user, w.Code, w.Body)
	}
	var got struct {
		ID     string            `json:"capability_id"`
		Result map[string]string `json:"service_result"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.Result["account"] != user {
		t.Fatalf("service_result names %q, want %q", got.Result["account"], user)
	}
	return got.ID
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("not JSON: %s", raw)
	}
	return out
}

// Two accounts approved for one app: a call that names neither is answered
// with the list and a question, never with one of them.
func TestSeveralAccountsAreNamedNeverGuessed(t *testing.T) {
	r := newRig(t, true)
	r.which()
	r.mintAccount(t, "user-1", "Me@Home.example")
	r.mintAccount(t, "user-1", "work@corp.example")

	w := r.do(http.MethodPost, "/tools/which", asUser("user-1", testApp), `{}`)
	if w.Code != http.StatusConflict {
		t.Fatalf("no account named, two approved: want 409, got %d %s", w.Code, w.Body)
	}
	if got := decode(t, w.Body.Bytes())["accounts"]; !reflect.DeepEqual(got, []any{"me@home.example", "work@corp.example"}) {
		t.Fatalf("the 409 lists the accounts: %v", got)
	}
	w = r.do(http.MethodPost, "/tools/which", asUser("user-1", testApp), `{"account":"WORK@corp.example"}`)
	if w.Code != http.StatusOK || decode(t, w.Body.Bytes())["account"] != "work@corp.example" {
		t.Fatalf("a named account reaches the tool: %d %s", w.Code, w.Body)
	}
}

// One account approved: nothing to name.
func TestOneAccountNeedsNoName(t *testing.T) {
	r := newRig(t, true)
	r.which()
	r.mintAccount(t, "user-1", "me@home.example")
	w := r.do(http.MethodPost, "/tools/which", asUser("user-1", testApp), `{}`)
	if w.Code != http.StatusOK || decode(t, w.Body.Bytes())["account"] != "me@home.example" {
		t.Fatalf("the only account is the one: %d %s", w.Code, w.Body)
	}
}

// An account connected here for another app only is not this app's to use:
// the refusal names it, and says which ones this app may use.
func TestAnAccountApprovedForAnotherAppOnly(t *testing.T) {
	r := newRig(t, true)
	r.which()
	r.mintAccount(t, "user-1", "me@home.example")
	r.connect(t, "user-1", "work@corp.example")
	if _, err := r.svc.Grants().Mint(context.Background(), "user-1", grant.Grant{
		Subject: "app:" + otherApp, Account: "work@corp.example", Permissions: []grant.Permission{grant.Read}, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	w := r.do(http.MethodPost, "/tools/which", asUser("user-1", testApp), `{"account":"work@corp.example"}`)
	body := decode(t, w.Body.Bytes())
	msg, _ := body["error"].(string)
	if w.Code != http.StatusForbidden || body["account"] != "work@corp.example" ||
		!strings.Contains(msg, "not approved") || !strings.Contains(msg, "Already approved for this assistant: me@home.example") {
		t.Fatalf("not this app's account: %d %s", w.Code, w.Body)
	}
	if body["needs_holder"] == true {
		t.Fatal("an account held here is not a restart: nothing to ask the device for")
	}
}

// Revoking one account for an app leaves the others working and in memory:
// the revoked one answers "revoked", the other still serves.
func TestRevokingOneAccountLeavesTheOther(t *testing.T) {
	r := newRig(t, true)
	r.which()
	home := r.mintAccount(t, "user-1", "me@home.example")
	r.mintAccount(t, "user-1", "work@corp.example")

	if w := r.do(http.MethodDelete, "/v1/capabilities/"+home, asHolder("user-1"), ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", w.Code)
	}
	w := r.do(http.MethodPost, "/tools/which", asUser("user-1", testApp), `{"account":"me@home.example"}`)
	body := decode(t, w.Body.Bytes())
	if w.Code != http.StatusForbidden || body["revoked"] != true || body["account"] != "me@home.example" || body["needs_holder"] == true {
		t.Fatalf("the revoked account: %d %s", w.Code, w.Body)
	}
	// With one account left, a call that names none is that one.
	w = r.do(http.MethodPost, "/tools/which", asUser("user-1", testApp), `{}`)
	if w.Code != http.StatusOK || decode(t, w.Body.Bytes())["account"] != "work@corp.example" {
		t.Fatalf("the other account still serves: %d %s", w.Code, w.Body)
	}
	if got := r.creds.Accounts(context.Background(), "user-1"); !reflect.DeepEqual(got, []string{"work@corp.example"}) {
		t.Fatalf("only the revoked account's credential goes: %v", got)
	}
	if len(r.forgot) != 1 {
		t.Fatalf("the connector is told to close that account's connections, once: %v", r.forgot)
	}
}

// Approving another app when several accounts are held here: the mint asks
// which (the connector's question, address first), and an address already
// connected, answered alone, is covered without being proved again.
func TestMintWithSeveralAccountsAsksWhichThenCoversIt(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "user-1", "me@home.example")
	r.connect(t, "user-1", "work@corp.example")

	w := r.do(http.MethodPost, "/v1/capabilities", asHolder("user-1"), mintBody([]string{"read"}, nil))
	if w.Code != http.StatusPreconditionRequired {
		t.Fatalf("several accounts and none answered: want the question (428), got %d %s", w.Code, w.Body)
	}
	w = r.do(http.MethodPost, "/v1/capabilities", asHolder("user-1"), mintBody([]string{"read"}, map[string]any{"user": "work@corp.example"}))
	if w.Code != http.StatusOK {
		t.Fatalf("an address already connected, alone: %d %s", w.Code, w.Body)
	}
	got := r.svc.Grants().ForApp(context.Background(), "user-1", "app:"+testApp)
	if len(got) != 1 || got[0].Account != "work@corp.example" {
		t.Fatalf("the grant covers the account answered: %+v", got)
	}
}

// The mint declares what was connected, flat, for the wallet to group by.
func TestMintDeclaresProviderProductAndCategory(t *testing.T) {
	r := newRig(t, true)
	r.svc.o.Describe = func(a account) Description {
		return Description{ProviderID: "example", ProviderName: "Example", Product: "Example Box"}
	}
	r.svc.o.Category = "Boxes"
	w := r.do(http.MethodPost, "/v1/capabilities", asHolder("user-1"), mintBody([]string{"read"}, map[string]any{"user": "me@home.example", "password": "pw"}))
	var got struct {
		Result map[string]string `json:"service_result"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	want := map[string]string{"account": "me@home.example", "kind": testKind, "provider_id": "example", "provider": "Example", "product": "Example Box", "category": "Boxes"}
	if !reflect.DeepEqual(got.Result, want) {
		t.Fatalf("service_result = %v, want %v", got.Result, want)
	}
	w = r.do(http.MethodGet, "/v1/capabilities", asHolder("user-1"), "")
	if !strings.Contains(w.Body.String(), `"product":"Example Box"`) || !strings.Contains(w.Body.String(), `"account":"me@home.example"`) {
		t.Fatalf("the capability list declares the same: %s", w.Body)
	}
}

// Every tool in the served catalogue takes the account argument.
func TestCatalogueOffersTheAccountArgument(t *testing.T) {
	r := newRig(t, true)
	w := r.do(http.MethodGet, mcp.CataloguePath, nil, "")
	var cat struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Properties map[string]any `json:"properties"`
			} `json:"input_schema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cat); err != nil || len(cat.Tools) == 0 {
		t.Fatalf("catalogue: %v %s", err, w.Body)
	}
	for _, tool := range cat.Tools {
		if _, ok := tool.InputSchema.Properties["account"]; !ok {
			t.Fatalf("tool %s does not offer account: %+v", tool.Name, tool.InputSchema)
		}
	}
}

// A tool over accounts (the account tool) sees every account this app may
// use, and still refuses like any tool when there is none.
func TestToolOverAccountsSeesEveryApprovedAccount(t *testing.T) {
	r := newRig(t, true)
	r.svc.ToolOverAccounts(r.mux, "/tools/accounts", grant.Read, func(ctx context.Context, _ string, _ json.RawMessage) (any, error) {
		return map[string]any{"accounts": AccountsOf(ctx), "one": AccountOf(ctx)}, nil
	})
	if w := r.do(http.MethodPost, "/tools/accounts", asUser("user-1", testApp), `{}`); w.Code != http.StatusForbidden {
		t.Fatalf("nothing connected: want the usual refusal, got %d %s", w.Code, w.Body)
	}
	r.mintAccount(t, "user-1", "me@home.example")
	r.mintAccount(t, "user-1", "work@corp.example")
	w := r.do(http.MethodPost, "/tools/accounts", asUser("user-1", testApp), `{}`)
	body := decode(t, w.Body.Bytes())
	if w.Code != http.StatusOK || !reflect.DeepEqual(body["accounts"], []any{"me@home.example", "work@corp.example"}) || body["one"] != "" {
		t.Fatalf("over accounts: %d %s", w.Code, w.Body)
	}
}

// One account held here and a mint that names none: the holder is asked, and
// nothing is granted. Their phone may have kept no details, so its screen
// would not have shown which account this is.
func TestAMintNamingNoAccountNeverGrantsTheOneHeld(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "user-1", "me@home.example")
	for _, setup := range []map[string]any{nil, {}} {
		w := r.do(http.MethodPost, "/v1/capabilities", asHolder("user-1"), mintBody([]string{"read"}, setup))
		if w.Code != http.StatusPreconditionRequired || decode(t, w.Body.Bytes())["elicit"] == nil {
			t.Fatalf("setup %v: want the question (428), got %d %s", setup, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "me@home.example") {
			t.Fatalf("the question names the account: %s", w.Body)
		}
	}
	if got, _ := r.svc.Grants().List(context.Background(), "user-1"); len(got) != 0 {
		t.Fatalf("granted without a word from the holder: %+v", got)
	}
}

// The holder's wallet is told which accounts are here and what to send back
// for each. What it is given is accepted as it stands.
func TestTheHoldersWalletSeesTheAccountsHeld(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "user-1", "Work@corp.example")
	r.connect(t, "user-1", "me@home.example")
	r.connect(t, "user-2", "other@home.example")

	var got struct {
		Needed   bool             `json:"needed"`
		Message  string           `json:"message"`
		Schema   map[string]any   `json:"requestedSchema"`
		Accounts []map[string]any `json:"accounts"`
	}
	w := r.do(http.MethodGet, "/v1/capabilities/setup", asHolder("user-1"), "")
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.Needed || got.Message == "" || got.Schema == nil {
		t.Fatalf("the question comes with the list: %d %s", w.Code, w.Body)
	}
	if len(got.Accounts) != 2 || got.Accounts[0]["account"] != "me@home.example" || got.Accounts[1]["account"] != "work@corp.example" {
		t.Fatalf("this holder's accounts, sorted, and nobody else's: %v", got.Accounts)
	}
	w = r.do(http.MethodPost, "/v1/capabilities", asHolder("user-1"), mintBody([]string{"read"}, got.Accounts[1]["setup"].(map[string]any)))
	if w.Code != http.StatusOK {
		t.Fatalf("what the list gave is refused: %d %s", w.Code, w.Body)
	}
	if g := r.svc.Grants().ForApp(context.Background(), "user-1", "app:"+testApp); len(g) != 1 || g[0].Account != "work@corp.example" {
		t.Fatalf("the grant covers the account chosen: %+v", g)
	}
	if w := r.do(http.MethodGet, "/v1/capabilities/setup", asHolder("new"), ""); !strings.Contains(w.Body.String(), `"accounts":[]`) {
		t.Fatalf("none held is an empty list: %s", w.Body)
	}
}

// An app relaying the question learns nothing about the holder: the answer is
// the same for one with an account, one without, and an address it guessed.
func TestAnAppCannotTellWhatIsConnected(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "user-1", "me@home.example")
	app := map[string]string{caller.PeerAppHeader: testApp}
	ask := func(q string) string {
		w := r.do(http.MethodGet, "/v1/capabilities/setup?subject="+q, app, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body)
		}
		return w.Body.String()
	}
	want := ask("nobody")
	if strings.Contains(want, "accounts") || !strings.Contains(want, `"needed":true`) {
		t.Fatalf("an app is told of accounts: %s", want)
	}
	for _, q := range []string{"user-1", "user-1&account=me@home.example", "user-1&account=guess@home.example"} {
		if got := ask(q); got != want {
			t.Fatalf("%s is told apart: %s, not %s", q, got, want)
		}
	}
}
