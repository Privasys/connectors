// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package check

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/connectors/sdk/broker"
)

type fakeApprovals struct {
	status broker.Status
	asked  []string
}

func (f *fakeApprovals) Ask(_ context.Context, sub string, retry bool) (broker.Ask, error) {
	if !retry {
		return broker.Ask{Status: "granted"}, nil
	}
	f.asked = append(f.asked, sub)
	return broker.Ask{Status: "pending", Nonce: "n-1", AppHost: "check.example"}, nil
}
func (f *fakeApprovals) Status(context.Context, string) (broker.Status, error) { return f.status, nil }

// roundTrip answers in the connectors' place.
type roundTrip func(*http.Request) *http.Response

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

const secret = "PRIVATE"

var answers = map[string]string{
	"list_messages":  `{"headers":[{"id":"1","subject":"PRIVATE","has_attachments":true},{"id":"2","repliable":true}]}`,
	"get_message":    `{"id":"1","text":"PRIVATE","attachments":[{"name":"PRIVATE.pdf","size":9,"part":"2"},{"name":"PRIVATE.docx","size":9,"part":"3"},{"name":"PRIVATE.exe","size":9,"part":"4"}]}`,
	"create_draft":   `{"draft":{"id":"d1"}}`,
	"delete_draft":   `{"ok":true}`,
	"list_sent":      `{"messages":[{"text":"PRIVATE"}],"count":1}`,
	"get_attachment": `{"name":"PRIVATE","text":"PRIVATE"}`,
	"list_calendars": `{"calendars":[{"name":"PRIVATE"}]}`,
	"list_events":    `{"events":[{"title":"PRIVATE"},{}],"unread_calendars":["PRIVATE"],"note":"PRIVATE"}`,
	"list_drives":    `{"drives":[{"id":"d","name":"PRIVATE"}]}`,
	"list_folder":    `{"items":[{"id":"f","name":"PRIVATE","folder":true},{"id":"x","name":"PRIVATE.xlsx","size":4}]}`,
	"get_file":       `{"file":{"name":"PRIVATE"},"text":"PRIVATE"}`,
}

func serve(t *testing.T, approvals *fakeApprovals, verified bool) (func(path, header string) (int, string), *[]*http.Request) {
	t.Helper()
	var calls []*http.Request
	targets := Targets()
	for i := range targets {
		targets[i].Approval = approvals
		targets[i].HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) *http.Response {
			calls = append(calls, r)
			body, status := answers[strings.TrimPrefix(r.URL.Path, "/tools/")], http.StatusOK
			if body == "" {
				body, status = `{"error":"no such tool"}`, http.StatusNotFound
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}
		})}
	}
	h := Handler(targets, verified)
	return func(path, header string) (int, string) {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if header != "" {
			r.Header.Set(ownerHeader, header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}, &calls
}

func approved() *fakeApprovals {
	return &fakeApprovals{status: broker.Status{Approved: true, Permissions: []string{"read"}, CapabilityID: "c-1"}}
}

func TestOnlyTheOwnerRunsIt(t *testing.T) {
	a := approved()
	run, calls := serve(t, a, true)
	for _, header := range []string{"", "role=admin; sub=eve", "sub=eve", "role=owner", "role=ownerx; sub=eve"} {
		for _, path := range []string{"/connect-mail", "/check-mail"} {
			if code, _ := run(path, header); code != http.StatusForbidden {
				t.Errorf("%s with %q: %d", path, header, code)
			}
		}
	}
	// A runtime that does not vouch for the header makes nobody the owner.
	unverified, more := serve(t, a, false)
	if code, _ := unverified("/check-mail", "role=owner; sub=ada"); code != http.StatusForbidden {
		t.Errorf("unverified: %d", code)
	}
	if len(*calls)+len(*more)+len(a.asked) != 0 {
		t.Error("something was asked or called for a stranger")
	}
}

func TestTheOwnersPhoneIsAsked(t *testing.T) {
	a := approved()
	run, _ := serve(t, a, true)
	code, body := run("/connect-calendar", "role=owner; sub=ada")
	if code != http.StatusOK || !strings.Contains(body, "n-1") || len(a.asked) != 1 || a.asked[0] != "ada" {
		t.Fatalf("%d %s %v", code, body, a.asked)
	}
}

func TestNothingIsCalledWithoutAnApproval(t *testing.T) {
	for _, st := range []broker.Status{{}, {Declined: true}, {Approved: true}} {
		run, calls := serve(t, &fakeApprovals{status: st}, true)
		if code, body := run("/check-mail", "role=owner; sub=ada"); code != http.StatusOK || !strings.Contains(body, `"failed":1`) || len(*calls) != 0 {
			t.Errorf("%+v: %d %s, %d calls", st, code, body, len(*calls))
		}
	}
}

func TestTheAnswerHoldsNothingAToolReturned(t *testing.T) {
	run, calls := serve(t, approved(), true)
	for path, want := range map[string]int{"/check-mail": 8, "/check-calendar": 3, "/check-files": 4} {
		code, body := run(path, "role=owner; sub=ada")
		var got struct{ Passed, Failed, Skipped int }
		if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK || got.Passed != want || got.Failed != 0 {
			t.Errorf("%s: %d %s", path, code, body)
		}
		if strings.Contains(body, secret) {
			t.Errorf("%s repeats what a tool returned: %s", path, body)
		}
	}
	for _, r := range *calls {
		if r.Header.Get("X-Privasys-Grant") != "c-1" || r.Header.Get("X-Privasys-On-Behalf-Of") != "" || !strings.HasSuffix(r.URL.Host, ".apps.test.privasys.org") {
			t.Errorf("%s: %v", r.URL, r.Header)
		}
	}
}

// Every route the manifest names exists and is the owner's, and every route
// there is, is named.
func TestTheCalendarsLeftOutAreCounted(t *testing.T) {
	run, _ := serve(t, approved(), true)
	if _, body := run("/check-calendar", "role=owner; sub=ada"); !strings.Contains(body, "2 events, 1 calendars the provider could not open") {
		t.Fatal(body)
	}
}

func TestTheManifestAndTheRoutesAgree(t *testing.T) {
	raw, err := os.ReadFile("privasys.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Tools []struct {
			Endpoint string `json:"endpoint"`
			Privasys struct {
				Auth string `json:"auth"`
			} `json:"x-privasys"`
		} `json:"tools"`
		Resources []struct {
			Name string `json:"name"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, tool := range m.Tools {
		named[tool.Endpoint] = tool.Privasys.Auth == "owner"
	}
	declared := map[string]bool{}
	for _, r := range m.Resources {
		declared[r.Name] = true
	}
	for _, target := range Targets() {
		if !named["/connect-"+target.Name] || !named["/check-"+target.Name] || !declared[target.Name] || len(target.AppID) != 32 {
			t.Errorf("%s is not declared for the owner", target.Name)
		}
	}
	if len(named) != 2*len(Targets()) {
		t.Errorf("%d routes named", len(named))
	}
}
