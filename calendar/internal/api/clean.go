// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"slices"

	"github.com/Privasys/connectors/calendar/internal/cal"
	"github.com/Privasys/connectors/sdk/redact"
)

// What leaves for the agent passes the credential filter here, titles, places
// and names included; the driver has already cleaned the description. The
// search looks at the event as the calendar holds it, before this. Everything
// here works on copies.

func cleanEvent(ev cal.Event) cal.Event {
	n := redact.Fields(&ev.Title, &ev.Location)
	ev.Attendees = slices.Clone(ev.Attendees)
	for i := range ev.Attendees {
		n += redact.Fields(&ev.Attendees[i].Name)
	}
	if ev.Organiser != nil {
		o := *ev.Organiser
		n += redact.Fields(&o.Name)
		ev.Organiser = &o
	}
	ev.Redactions += n
	return ev
}

func cleanEvents(in []cal.Event) []cal.Event {
	out := make([]cal.Event, len(in))
	for i, ev := range in {
		out[i] = cleanEvent(ev)
	}
	return out
}

func cleanCalendars(in []cal.Calendar) []cal.Calendar {
	out := slices.Clone(in)
	for i := range out {
		out[i].Redactions = redact.Fields(&out[i].Name, &out[i].Description)
	}
	return out
}

func cleanNames(in []string) []string {
	out := slices.Clone(in)
	for i := range out {
		redact.Fields(&out[i])
	}
	return out
}
