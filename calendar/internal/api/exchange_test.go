// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/connectors/calendar/internal/cal"
	"github.com/Privasys/connectors/calendar/internal/caldavdrv"
	"github.com/Privasys/connectors/calendar/internal/store"
	"github.com/Privasys/connectors/sdk/ews"
	"github.com/Privasys/connectors/sdk/ews/ewssetup"
)

type exchangeCalendar struct {
	*fakeDriver
	fail error
}

func (e exchangeCalendar) Calendars(ctx context.Context) ([]cal.Calendar, error) {
	if e.fail != nil {
		return nil, e.fail
	}
	return e.fakeDriver.Calendars(ctx)
}

func (e exchangeCalendar) Propose(context.Context, string, cal.Proposal) (cal.Event, error) {
	return cal.Event{}, cal.ErrReadOnly
}

func companyRig(t *testing.T) (*rig, *[]ews.Config) {
	r := newRig(t, false)
	r.s.finder = &ews.Finder{Probe: func(_ context.Context, u string) bool {
		return strings.Contains(u, "//mail.self.example/") || strings.Contains(u, "//mail.tenant.example/")
	}}
	var opened []ews.Config
	r.s.openExchange = func(_ context.Context, cfg ews.Config) (cal.Driver, error) {
		opened = append(opened, cfg)
		d := exchangeCalendar{fakeDriver: newFakeDriver(caldavdrv.Config{})}
		if cfg.Password == "wrong" {
			d.fail = ews.ErrLogin
		}
		return d, nil
	}
	return r, &opened
}

func TestACompanyCalendarIsConnectedAndReadOnly(t *testing.T) {
	r, opened := companyRig(t)
	user := "ada@self.example"
	w := r.do(http.MethodPost, "/v1/capabilities", asHolder("h1"), mintBody(map[string]any{"user": user}))
	if w.Code != http.StatusPreconditionRequired || !strings.Contains(w.Body.String(), "mail.self.example") || len(*opened) != 0 {
		t.Fatalf("the server is shown before anything is sent: %d %s", w.Code, w.Body)
	}
	w = r.do(http.MethodPost, "/v1/capabilities", asHolder("h1"), mintBody(map[string]any{"user": user, "server": "mail.self.example", "password": "pw"}))
	if w.Code/100 != 2 || (*opened)[0].Mailbox != user {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = r.call(t, "h1", "propose_event", `{"title":"x","start":"2026-10-05T09:00:00Z","end":"2026-10-05T10:00:00Z"}`)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "read-only") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestAHybridCompanyAsksWhereTheCalendarIs(t *testing.T) {
	r, _ := companyRig(t)
	w := r.do(http.MethodPost, "/v1/capabilities", asHolder("h1"), mintBody(map[string]any{"user": "ada@tenant.example"}))
	if w.Code != http.StatusPreconditionRequired || !strings.Contains(w.Body.String(), ewssetup.Own) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestARefusedCompanyPasswordIsTriedOnce(t *testing.T) {
	r, opened := companyRig(t)
	_ = r.s.credStore().Put(context.Background(), "h1", "ada@self.example", store.Account{
		Provider: store.ProviderExchange, Endpoint: "https://mail.self.example/EWS/Exchange.asmx", User: "ada@self.example", SignInName: "ada", Secret: "wrong"})
	for range 3 {
		if w := r.call(t, "h1", "list_calendars", `{}`); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "ask_again") {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if len(*opened) != 1 {
		t.Fatalf("a refused password was tried %d times", len(*opened))
	}
}
