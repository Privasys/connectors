// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/connectors/calendar/internal/cal"
)

type titled struct{ *fakeDriver }

func (t *titled) Calendars(context.Context) ([]cal.Calendar, error) {
	return []cal.Calendar{{ID: "c-482913", Name: "code 482913", Description: "Your code is 482913"}}, nil
}

func TestTitlesAndNamesPassTheFilterInEveryTool(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "u1")
	r.call(t, "u1", "list_events", `{}`) // opens the driver
	drv := r.drivers[len(r.drivers)-1]
	for i := range drv.events {
		ev := &drv.events[i]
		ev.Title, ev.Location = "482913 is your Acme code", "Door code: 482913"
		ev.Attendees = []cal.Attendee{{Name: "Acme code 482913", Address: "a@example.org"}}
		ev.Organiser = &cal.Attendee{Name: "Acme code 482913", Address: "o@example.org"}
		ev.Redactions = 1
	}
	drv.unread = []string{"Acme code 482913"}
	r.s.mu.Lock()
	for _, c := range r.s.conns {
		if c.drv == cal.Driver(drv) {
			c.drv = &titled{drv}
		}
	}
	r.s.mu.Unlock()
	window := `"from":"2026-10-05","to":"2026-10-06"`
	for tool, body := range map[string]string{
		"list_calendars": `{}`,
		"list_events":    `{` + window + `}`,
		"search":         `{` + window + `,"query":"482913"}`, // the search still sees the real title
		"get_event":      `{"id":"theirs"}`,
		"free_busy":      `{` + window + `}`,
		"propose_event":  `{"title":"Acme code 482913","start":"2026-10-05","end":"2026-10-06"}`,
		"update_event":   `{"id":"mine","location":"x"}`,
		"account":        `{}`,
	} {
		w := r.call(t, "u1", tool, body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tool, w.Code, w.Body)
		}
		if strings.Contains(strings.ReplaceAll(w.Body.String(), "c-482913", ""), "482913") {
			t.Errorf("%s: %s", tool, w.Body)
		}
		switch tool {
		case "list_events", "search", "get_event", "update_event":
			if !strings.Contains(w.Body.String(), `"redactions":5`) {
				t.Errorf("%s: the count is one number for the event: %s", tool, w.Body)
			}
		case "list_calendars":
			if !strings.Contains(w.Body.String(), `"redactions":2`) {
				t.Errorf("%s: %s", tool, w.Body)
			}
		}
	}
	if drv.events[0].Title != "482913 is your Acme code" || drv.events[0].Organiser.Name != "Acme code 482913" {
		t.Errorf("the driver's data changed: %+v", drv.events[0])
	}
}
