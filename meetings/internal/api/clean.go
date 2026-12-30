// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"slices"

	"github.com/Privasys/connectors/meetings/internal/archive"
	"github.com/Privasys/connectors/meetings/internal/meet"
	"github.com/Privasys/connectors/sdk/redact"
)

// What leaves for the agent passes the credential filter here, titles and
// names included. What is kept in the holder's Drive is the transcript as the
// provider made it. Everything here works on copies.

func cleanMeeting(m meet.Meeting) meet.Meeting {
	n := redact.Fields(&m.Title)
	if m.Organiser != nil {
		o := *m.Organiser
		n += redact.Fields(&o.Name)
		m.Organiser = &o
	}
	m.Participants = slices.Clone(m.Participants)
	for i := range m.Participants {
		n += redact.Fields(&m.Participants[i].Name)
	}
	m.Redactions = n
	return m
}

func cleanMeetings(in []meet.Meeting) []meet.Meeting {
	out := make([]meet.Meeting, len(in))
	for i, m := range in {
		out[i] = cleanMeeting(m)
	}
	return out
}

// cleanSaved covers the file names, which are made from the title.
func cleanSaved(s archive.Saved) archive.Saved {
	redact.Fields(&s.MarkdownPath, &s.VTTPath)
	return s
}

func cleanNames(in []string) []string {
	out := append([]string{}, in...)
	for i := range out {
		redact.Fields(&out[i])
	}
	return out
}
