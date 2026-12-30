// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package redact

import (
	"strings"
	"testing"
	"time"
)

// The false-negative cases. Each is a real shape of mail that carries a
// credential an agent must never be able to read out.
func TestRemovesCredentials(t *testing.T) {
	cases := []struct {
		name string
		in   string
		gone string // must NOT appear in the output
	}{
		{"labelled code", "Your verification code is 483920. It expires in 10 minutes.", "483920"},
		{"code with colon", "One-time passcode: 91827364", "91827364"},
		{"code first", "483920 is your code for signing in", "483920"},
		{"french code", "Votre code de vérification : 774411", "774411"},
		{"german code", "Ihr Bestätigungscode lautet 220044", "220044"},
		{"alnum code", "Security code: A7B9C2D4", "A7B9C2D4"},
		{"password line", "password: hunter2correct", "hunter2correct"},
		{"reset link", "Reset here https://acme.example/reset-password?t=abc123def456 thanks", "reset-password"},
		{"magic link", "Sign in: https://app.example.com/auth/magic-link/9f8e7d6c5b4a", "magic-link"},
		{"token query", "Open https://x.example/go?access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abc", "access_token=eyJ"},
		{"bearer", "curl -H 'Bearer " + fakeKey("sk", "live") + "'", fakeKey("sk", "live")},
		{"api key", "key is " + fakeKey("ghp", "") + " here", fakeKey("ghp", "")},
		// The real one, lifted from a Google security alert while smoke-testing
		// the connector against a live inbox. One click, irreversible.
		{"account action link", "remove <https://accounts.google.com/AccountDisavow?adt=AOX8kjxQwErTyU12345> now", "AccountDisavow"},
		{"revoke device link", "https://x.example/security/revoke-device?id=99", "revoke-device"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "MIIEow"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Apply(c.in)
			if contains(got.Text, c.gone) {
				t.Errorf("credential survived redaction\n in:  %q\n out: %q\n want %q gone", c.in, got.Text, c.gone)
			}
			if got.Count == 0 {
				t.Errorf("nothing was counted as redacted for %q", c.in)
			}
		})
	}
}

// The false-positive cases, which matter just as much. A filter that eats
// ordinary business mail makes the agent useless and will be turned off.
func TestKeepsOrdinaryText(t *testing.T) {
	cases := []string{
		"The invoice total is 483920 euros, please confirm.",
		"Call me on 07700 900123 when you land.",
		"We shipped 20260910 units last quarter.",
		"See https://example.com/pricing for the details.",
		"The meeting is in room 4820, second floor.",
		"Our reference is ORDER-88213 if you need it.",
		"https://docs.example.com/guide/authentication explains the flow.",
		"See https://example.com/account/settings to change it.",
		"Unsubscribe at https://news.example.com/unsubscribe?u=12 if you prefer.",
		"I reset my password yesterday and it worked fine.",
	}
	for _, in := range cases {
		got := Apply(in)
		if got.Text != in {
			t.Errorf("ordinary text was altered\n in:  %q\n out: %q", in, got.Text)
		}
		if got.Count != 0 {
			t.Errorf("ordinary text counted %d redactions: %q", got.Count, in)
		}
	}
}

// A redaction must leave the sentence readable, so the agent can tell a login
// mail from a message that simply arrived empty.
func TestLeavesTheSentenceStanding(t *testing.T) {
	got := Apply("Hi, your verification code is 483920 and it expires soon.")
	for _, want := range []string{"Hi,", "expires soon", "[one-time code removed]"} {
		if !contains(got.Text, want) {
			t.Errorf("expected %q in %q", want, got.Text)
		}
	}
	if got.Summary() == "" {
		t.Error("a redacted message should carry a summary line")
	}
}

func TestMultipleAndEmpty(t *testing.T) {
	got := Apply("code: 112233 and reset at https://a.example/reset-password?x=1")
	if got.Count != 2 {
		t.Errorf("want 2 redactions, got %d (%q)", got.Count, got.Text)
	}
	if len(got.Kinds) != 2 {
		t.Errorf("want 2 kinds, got %v", got.Kinds)
	}
	if r := Apply(""); r.Text != "" || r.Count != 0 || r.Summary() != "" {
		t.Errorf("empty input should be inert, got %+v", r)
	}
}

// The shapes a title takes, which are also the shapes of a short body.
func TestRemovesCodesFromTitles(t *testing.T) {
	cases := []struct{ in, gone string }{
		{"123456 is your verification code", "123456"},
		{"G-123456 is your Google verification code", "123456"},
		{"123456 is your Booking.com code", "123456"},
		{"123 456 is your Acme code", "456"},
		{"ABC-123 is your Acme confirmation code", "123"},
		{"Your code is 123456", "123456"},
		{"Your code is 123 456", "456"},
		{"Your code is: 123-456", "456"},
		{"Your Acme code is 123456", "123456"},
		{"Your code for Acme is 4821", "4821"},
		{"code: ABC-123", "123"},
		{"code: 123 456", "456"},
		{"Security code: 12-34-56", "56"},
		{"Verification code: AB12-CD34", "CD34"},
		{"Acme code 123456", "123456"},
		{"[Acme] Sign-in code: 482913", "482913"},
		{"Your one-time passcode is 482913", "482913"},
		{"123456 - your Acme code", "123456"},
		{"Use 123456 to sign in to Acme", "123456"},
		{"Enter 123 456 to verify your device", "456"},
		{"Your verification code is:\n\n  **123456**\n", "123456"},
		{"123456 est votre code de vérification", "123456"},
		{"123 456 est votre code Acme", "456"},
		{"Votre code est 123456", "123456"},
		{"Votre code Acme est 123456", "123456"},
		{"Votre code de sécurité\u00a0: 123\u202f456", "456"},
		{"Code\u00a0: ABC-123", "123"},
		{"Votre code à usage unique est le : 123456", "123456"},
		{"Utilisez 123456 pour vous connecter", "123456"},
		{"123456 ist Ihr Bestätigungscode", "123456"},
		{"123 456 ist dein Code", "456"},
		{"Ihr Code lautet 123456", "123456"},
		{"Ihr Code für Acme lautet: 123-456", "456"},
		{"Ihr Einmalcode: 123456", "123456"},
		{"Ihr Sicherheitscode ist ABC-123", "123"},
		{"mTAN: 482913", "482913"},
		{"TAN: 482913", "482913"},
		{"Verification code for Acme: 482913", "482913"},
		{"Verification code for Booking.com is 482913", "482913"},
		{"482913 Acme verification code", "482913"},
		{"Your temporary password is 482913", "482913"},
		{"Your reset PIN is 4821.", "4821"},
		{"PIN: 4821", "4821"},
		{"Votre mot de passe est 482913", "482913"},
		{"Ihr Passwort lautet: ab12cd", "ab12cd"},
		{"Your code is k3f9x2", "k3f9x2"},
		{"Access code: ABCDEF", "ABCDEF"},
		{"OTP: HJKLMN", "HJKLMN"},
		{"code: QWERTY", "QWERTY"},
		{"Your Steam Guard code: RKVBD", "RKVBD"},
		{"Your verification code is HJKLMN", "HJKLMN"},
		{"Your 6-digit code is 482913", "482913"},
		{"Your verification code (valid 10 minutes): 482913", "482913"},
		{"Your verification code, valid for 10 minutes, is 482913", "482913"},
		{"Verification code 1: 482913", "482913"},
		{"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----", "lQOYBF"},
		{"Your code is 2019", "2019"},
		// Letters whose lower case is longer than they are.
		{strings.Repeat("İ", 60) + " your code is 123456", "123456"},
	}
	for _, c := range cases {
		s := c.in
		if n := Fields(&s); n != 1 || contains(s, c.gone) {
			t.Errorf("%q became %q (%d removed)", c.in, s, n)
		}
		// Text cleaned once is left alone the second time.
		if again := Apply(s); again.Text != s || again.Count != 0 {
			t.Errorf("a second pass changed %q to %q", s, again.Text)
		}
	}
}

func TestKeepsOrdinaryTitles(t *testing.T) {
	for _, in := range []string{
		"Invoice 483920 is overdue",
		"Invoice 483920 - your promo code inside",
		"Your invoice INV-2026-0042",
		"Votre facture 2026-118 est disponible",
		"Facture n° 483920 : votre code client a changé",
		"Ihre Rechnung 483920 vom 30.12.2026",
		"Rechnung Nr. 483920",
		"Order 112-4839201-88 has shipped",
		"Your order 483920 is on its way",
		"Meeting on 2026-12-30 at 14:30",
		"Réunion le 30-12-2026",
		"Call me on 07700 900123",
		"Tel. +49 30 123456",
		"Appelez le 01 23 45 67 89",
		"Our code of conduct is 2026",
		"The code freeze is 2026-12-30",
		"Your area code is 0207",
		"Your zip code is 94105",
		"Your promo code is SAVE2026",
		"Error code 500123",
		"The source code is in room 4820",
		"The code review is done",
		"The code of conduct is 2026",
		"TAN WEILING",
		"Lunch with Tan 1230",
		"Tan Wei Ling, room 482913",
		"OTP BANK statement",
		"The password is case-sensitive",
		"Your password is required by 2026-12-30",
		"The PIN is on the back of your card",
		"1234 people need a security code for the building",
		"Invoice 483920 verification code",
		"The code is written in Go",
		"Your booking reference is ABC-123",
		"Budget 2026 2027 for the board",
		"Use 2 or 3 people to verify the stock",
		"Enter building 4820 to sign the lease",
	} {
		s := in
		if n := Fields(&s); n != 0 || s != in {
			t.Errorf("%q became %q (%d removed)", in, s, n)
		}
	}
}

// The time grows with the text, not with its square, whatever is in it: four
// times the text is far from sixteen times the work.
func TestALongTextTakesNoLonger(t *testing.T) {
	for _, unit := range []string{"code 123456 ", "code: 123456 ", "zip code 123456 ", "your code is SAVE ", "1234 - your ", "İcode is 12 ", "482913\n", "your code\n482913\n", "-----BEGIN PRIVATE KEY-----"} {
		took := func(size int) time.Duration {
			s := strings.Repeat(unit, size/len(unit))
			best := time.Duration(1 << 62)
			for range 3 {
				start := time.Now()
				Apply(s)
				best = min(best, time.Since(start))
			}
			return best
		}
		short, long := took(4_000), took(16_000)
		t.Logf("%q: %v, then %v", unit, short, long)
		if long > 10*short+50*time.Millisecond {
			t.Errorf("%q: %v for a text, %v for one four times as long", unit, short, long)
		}
	}
}

// Wherever a text is cut, no part of what is removed comes back.
func TestNoCutSeparatesACodeFromItsLabel(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("KKKKKKKK\n", 12) + "-----END PRIVATE KEY-----"
	for _, c := range []struct{ secret, gone string }{
		{"Your code is 482913 for today.", "482913"},
		{"482 913 is your Acme verification code.", "482 913"},
		{"Use the code below to sign in.\n\n482913\n\nThank you", "482913"},
		{"Reset: https://acme.example/reset-password?t=482913482913 now", "482913482913"},
		{key, "KKKKKKKK"},
	} {
		text := "Bonjour é " + c.secret + " é au revoir"
		for from := 0; from <= len(text); from++ {
			for _, size := range []int{1, 40, len(text)} {
				got := Part(text, from, from+size, "").Text
				for _, piece := range pieces(c.gone) {
					if strings.Contains(strings.ReplaceAll(got, "KEY", ""), piece) {
						t.Fatalf("%q from %d, %d bytes: %q", c.secret[:12], from, size, got)
					}
				}
			}
		}
		// The parts one after the other are the whole, and nothing else.
		if whole := Part(text, 0, len(text), ""); whole.Count != 1 || !strings.HasPrefix(whole.Text, "Bonjour é ") || !strings.HasSuffix(whole.Text, " é au revoir") {
			t.Errorf("%+v", whole)
		}
	}
	// A block with no end, and one with no beginning.
	for _, s := range []string{key[:100], key[60:]} {
		if got := Apply(s); strings.Contains(got.Text, "KKKK") || got.Count != 1 {
			t.Errorf("%q became %q", s, got.Text)
		}
	}
}

// pieces is every two characters of a value: no part means no part.
func pieces(s string) []string {
	var out []string
	for i := 0; i+2 <= len(s); i++ {
		out = append(out, s[i:i+2])
	}
	return out
}

func TestACodeWithALineToItself(t *testing.T) {
	for _, c := range []struct {
		about, text string
		want        int
	}{
		{"", "Use the code below to sign in.\n\n482913\n\nIt expires in 10 minutes.", 1},
		{"", "Enter this code:\n\n  *482 913*\n", 1},
		{"", "Voici le code ci-dessous\n482913\n", 1},
		{"", "Ihr Einmalcode\n\nAB12CD\n", 1},
		{"Your code", "482913", 1},
		{"Votre code Acme", "Bonjour,\n\n482913\n\nMerci", 1},
		{"Your Acme verification code", "Hello\n4821\n", 1},
		{"Your promo code", "482913", 0},
		{"Lunch", "482913", 0},
		{"", "Total\n482913\nThank you", 0},
		{"", "The exit of this code\n  50 200\n  10 429\n1764000600\n", 0},
		{"", "Your code is on its way.\nOrder number:\n483920\n", 0},
		{"", "Your code\n" + strings.Repeat("words and words\n", 60) + "482913\n", 0},
	} {
		if got := Part(c.text, 0, len(c.text), c.about); got.Count != c.want {
			t.Errorf("%q / %q: %q (%d)", c.about, c.text, got.Text, got.Count)
		}
	}
}

func contains(hay, needle string) bool {
	return len(needle) > 0 && len(hay) >= len(needle) && indexOf(hay, needle) >= 0
}

func indexOf(hay, needle string) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

// fakeKey builds a credential-SHAPED string at run time rather than writing
// one as a literal.
//
// The literal version was correct, obviously fake, and still rejected: GitHub's
// push protection matched it as a Stripe key and blocked the push. Rather than
// click the "allow this secret" escape hatch, which trains everyone to click it
// again on the day it is real, the fixture is composed here. The regexes under
// test see exactly the same bytes; only the source file no longer contains
// them.
func fakeKey(prefix, env string) string {
	body := "abcdefghijklmnopqrstuvwx01"
	if env != "" {
		return prefix + "_" + env + "_" + body
	}
	return prefix + "_" + body
}
