// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/connectors/meetings/internal/meet"
)

func TestTitlesAndNamesPassTheFilterInEveryTool(t *testing.T) {
	r := newRig(t)
	r.archive.approved = true
	r.connect(t, "u1", meet.ProviderZoom)
	r.call(t, "u1", "list_meetings", `{}`) // opens the driver
	drv := r.drivers[len(r.drivers)-1]
	m := &drv.meetings[0]
	m.Title = "Acme code 482913"
	m.Organiser = &meet.Person{Name: "Acme code 482913"}
	m.Participants = []meet.Person{{Name: "Acme code 482913"}}
	since := now.Add(-48 * time.Hour).Format(time.RFC3339Nano)
	for _, c := range []struct{ tool, body, want string }{
		{"list_meetings", `{}`, `"redactions":3`},
		{"get_transcript", `{"meeting_id":"m-1"}`, `"redactions":4`}, // and the one in the text
		{"get_transcript", `{"meeting_id":"m-1","format":"vtt"}`, `"redactions":4`},
		{"save_transcript", `{"meeting_id":"m-1"}`, `"redactions":3`},
		{"changes", `{"since":"` + since + `"}`, `"redactions":1`},
	} {
		w := r.call(t, "u1", c.tool, c.body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.tool, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "482913") || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: want %s: %s", c.tool, c.want, w.Body)
		}
	}
	// What is kept in the holder's Drive is the meeting as it was.
	if len(r.archive.saves) != 1 || r.archive.saves[0].Title != "Acme code 482913" || m.Participants[0].Name != "Acme code 482913" {
		t.Errorf("the driver's data changed: %+v", r.archive.saves)
	}
}
