// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package mailtext

import (
	"strings"
	"testing"
)

// The caller chooses the limit, and the provider's answer may end anywhere:
// no part of a code comes back either way.
func TestOwnNeverReturnsPartOfACode(t *testing.T) {
	for _, body := range []string{
		"Hello,\n\nyour code is 482 913 for today.\n\nThank you.",
		"482 913 is your Acme verification code.\n\nThank you.",
		"Use the code below to sign in.\n\n482 913\n\nThank you.",
	} {
		for at := 0; at <= len(body); at++ {
			limited, short := Own(body, "", at, false)
			ended, _ := Own(body[:at], "", 1<<20, at < len(body))
			for _, got := range []string{limited.Text, ended.Text} {
				if strings.Contains(got, "48") || strings.Contains(got, "91") {
					t.Fatalf("%q at %d: %q", body[:12], at, got)
				}
			}
			if short != (at < len(body)) {
				t.Errorf("at %d: truncated is %v", at, short)
			}
		}
	}
}

func TestOwnUsesTheSubjectAndKeepsTheRest(t *testing.T) {
	if got, _ := Own("482913", "Your Acme code", 1000, false); got.Count != 1 {
		t.Errorf("%+v", got)
	}
	long := strings.Repeat("plain words ", 200)
	if got, short := Own(long, "", 1000, false); len(got.Text) != 1000 || !short {
		t.Errorf("%d bytes, truncated %v", len(got.Text), short)
	}
	// Cut inside the quoted history: the sender's own words are all there.
	reply := "Yes, Tuesday works.\n\nOn Mon, 7 Dec 2026, Ana <ana@example.com> wrote:\n> " + strings.Repeat("history ", 200)
	if got, short := Own(reply, "", 1<<20, true); got.Text != "Yes, Tuesday works." || !short {
		t.Errorf("%q %v", got.Text, short)
	}
}
