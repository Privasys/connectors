// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cal

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestGather(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 10, 5, h, 0, 0, 0, time.UTC) }
	cals := []Calendar{{ID: "main", Name: "Main", Primary: true}, {ID: "team", Name: "Team"}, {ID: "old", Name: "Old"}}
	gather := func(fail map[string]error) ([]Event, error) {
		return Gather(cals, func(c Calendar) ([]Event, error) {
			if err := fail[c.ID]; err != nil {
				return nil, err
			}
			return []Event{{ID: c.ID, Start: at(map[string]int{"main": 12, "team": 9, "old": 10}[c.ID])}}, nil
		})
	}
	gone := fmt.Errorf("%w: gone", ErrNotFound)

	evs, err := gather(nil)
	if err != nil || len(evs) != 3 || evs[0].ID != "team" || evs[2].ID != "main" {
		t.Fatalf("all of them, soonest first: %+v %v", evs, err)
	}
	evs, err = gather(map[string]error{"old": gone})
	var p *Partial
	if !errors.As(err, &p) || len(p.Unread) != 1 || p.Unread[0] != "Old" || len(evs) != 2 {
		t.Fatalf("one gone is left out and named: %+v %v", evs, err)
	}
	if evs, err = gather(map[string]error{"main": gone}); !errors.Is(err, ErrNotFound) || evs != nil {
		t.Fatalf("the primary is never left out: %+v %v", evs, err)
	}
	cals[0].Primary = false // a provider that marks none as the default
	if evs, err = gather(map[string]error{"main": gone, "team": gone, "old": gone}); !errors.Is(err, ErrNotFound) || errors.As(err, &p) || evs != nil {
		t.Fatalf("none opened is a failure, not an empty schedule: %+v %v", evs, err)
	}
	cals[0].Primary = true
	refused := errors.New("refused")
	if evs, err = gather(map[string]error{"old": refused}); !errors.Is(err, refused) || evs != nil {
		t.Fatalf("any other fault fails the call: %+v %v", evs, err)
	}
}
