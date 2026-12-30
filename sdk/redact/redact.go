// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package redact removes credentials from a message before the agent sees it.
//
// This is the connector's job and not the skill's, for two reasons. It must
// hold even when the model has been talked into something, and a deterministic
// filter is auditable in a way that a sentence in a prompt is not.
//
// The attack it defeats is not persuasion, it is arithmetic: trigger a
// password reset on some service, wait for the mail to land, then get the
// agent to read the code out. Nothing about that requires the agent to
// misbehave, so nothing about the defence can depend on it behaving.
//
// The rule is to replace, never to delete. An agent handed a blank body will
// try to work out what the message was; an agent handed
// "[one-time code removed]" knows it was a login mail and moves on.
package redact

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Result is the cleaned text and what was taken out of it.
type Result struct {
	Text  string
	Count int
	Kinds []string
}

type rule struct {
	name        string
	re          *regexp.Regexp
	replacement string
	// group is the submatch to replace; 0 means the whole match.
	group int
	// ok, when set, has the last word on a match: what stands before it in
	// the text (its last lookBack bytes), and the value that would be
	// removed.
	ok func(before, value string) bool
}

// The parts the code rules are made of. Go's \s is ASCII only, and French
// puts a no-break space before a colon, so the spaces are spelled out.
const (
	sp = `[\s\x{00A0}\x{2009}\x{202F}]`
	// gap is what stands between a label and its code: spaces, punctuation,
	// and the marks an HTML or Markdown mail leaves around a code.
	gap = `[\s\x{00A0}\x{2009}\x{202F}:=.*_"'«“„>#\-–—]{0,12}`
	// split is a code written in groups: 123 456, 12-34-56, ABC-123.
	split = `[0-9]{2,4}(?:[ \x{00A0}\x{2009}\x{202F}\-][0-9]{2,4}){1,3}\b|[0-9A-Z]{2,5}(?:-[0-9A-Z]{2,5}){1,3}\b`
	// code is any of them, always with a digit: a word in capitals is not a
	// code. The groups first: the plain form would stop at the first one.
	// The digit in a group, and the length, are for the check (aValue).
	code = `(?-i:` + split + `|[0-9A-Z]{0,9}[0-9][0-9A-Z]{0,9})`
	// said is a code after "code is", where small letters count too.
	said = `(?:(?-i:` + split + `)|[0-9a-z]{0,9}[0-9][0-9a-z]{0,9})`
	// digits is a code of digits alone, for the rules with a weaker label.
	digits = `(?-i:[0-9]{3,4}[ \x{00A0}\x{2009}\x{202F}\-][0-9]{3,4}\b|[0-9]{4,8}\b)`
	is     = `(?:is|are|est|sont|ist|lautet|lauten|es)`
	verb   = `(?:` + is + `|:|=)`
	whose  = `(?:your|the|this|votre|ton|le|ihr|dein|der|das|su|tu)`
	// mid is the words between a label and its code. A dot may stand inside a
	// name (Booking.com), and does not when it ends a sentence. A number of
	// one or two digits may stand there ("valid 10 minutes"). No longer one
	// and no brackets: those would be another number, or what was removed.
	mid = `(?:[^.\n:=0-9\[\]]|\.[^\s0-9]|\b[0-9]{1,2}\b)`
	// noun is what a code is called. \p{L}* takes in German compounds
	// (Bestätigungscode, Einmalpasswort).
	noun = `(?:\p{L}*code|\p{L}*passwort|\p{L}*kennwort|c[oó]digo|password|passcode|pin|mot de passe)`
	// strong is a label that can only mean a way in.
	strong = `(?:one[- ]?time (?:code|password|passcode|pin)|(?:verification|security|confirmation|auth(?:entication|orization|orisation)?|access|log[- ]?in|sign[- ]?in|2FA|MFA|two[- ]factor|recovery|backup|reset|activation|pairing) code|OTP|mTAN|passcode|security pin|code de v[ée]rification|code de s[ée]curit[ée]|code d['’]acc[èe]s|code de connexion|code de confirmation|code de validation|code d['’]activation|code d['’]authentification|code [àa] usage unique|code [àa] usage temporaire|(?:Best[äa]tigungs|Sicherheits|Anmelde|Einmal|Zugangs|Zugriffs|Freischalt|Aktivierungs|Verifizierungs|Verifikations|Pr[üu]f|Authentifizierungs|Login)-?code|Einmal(?:passwort|kennwort)|c[oó]digo de (?:verificaci[oó]n|seguridad|acceso))`
)

// otherCode is the word before "code" that makes it something other than a
// way in: a postcode, a promotion, an area code.
var otherCode = regexp.MustCompile(`(?i)(?:area|zip|post|postal|country|error|status|promo|promotion|promotional|discount|voucher|coupon|gift|dress|bar|qr|source|product|item|order|tracking|booking|reference|ref|sort|swift|bic|vat|tax|customer|response|exit|http|room|building|project|cost|airport|colou?r|billing|invoice)[\s-]*$`)

// numbered is a word that says the number after it is a reference, an amount
// or a telephone number.
var numbered = regexp.MustCompile(`(?i)(?:invoice|order|booking|reservation|reference|ref|ticket|case|account|contract|policy|parcel|shipment|room|facture|commande|r[ée]servation|r[ée]f[ée]rence|dossier|contrat|rechnung|bestellung|buchung|auftrag|vertrag|kunden|phone|tel|call|no|nr|n°|num[ée]ro|nummer|number|eur|usd|gbp|chf)[\s\x{00A0}.:#°-]*$|[#€$£+]\s*$`)

// dated is a date or a year, which the looser rules leave alone.
var dated = regexp.MustCompile(`^(?:(?:19|20)[0-9]{2}|(?:19|20)[0-9]{2}\D[0-9]{2}\D[0-9]{2}|[0-9]{2}\D[0-9]{2}\D(?:19|20)?[0-9]{2}|(?:19|20)[0-9]{2}\D(?:19|20)?[0-9]{2})$`)

var (
	theCode = regexp.MustCompile(`[cC][oO][dD][eE]`)
	codeIs  = regexp.MustCompile(`(?i)code` + sp + `+(?:is|est|ist|lautet|es)\b` + gap + `$`)
)

// lookBack bounds what a check reads, so that a long text full of codes costs
// no more than its length. The longest label is well inside it.
const lookBack = 256

// lastWord is enough of the end of a text to hold its last word.
func lastWord(s string) string { return s[max(0, len(s)-32):] }

var hasDigit = regexp.MustCompile(`[0-9]`)

// aValue is the least a code is: four characters, one of them a digit.
func aValue(_, value string) bool {
	return len(value) >= 4 && hasDigit.MatchString(value)
}

// undated is aValue for the looser rules, which leave a date alone.
// "Your code is 2019" is a code; "the code of conduct is 2026" is a year.
func undated(before, value string) bool {
	return aValue(before, value) &&
		(!dated.MatchString(value) || (len(value) == 4 && codeIs.MatchString(before)))
}

// aCode is undated for the rules whose label is only the word "code": the
// word before it must not make it another kind of code.
func aCode(before, value string) bool {
	return undated(before, value) && !isOther(before)
}

func isOther(before string) bool {
	at := theCode.FindAllStringIndex(before, -1)
	return len(at) > 0 && otherCode.MatchString(lastWord(before[:at[len(at)-1][0]]))
}

// notNumbered is the check of the rules where the code stands first.
func notNumbered(before, value string) bool {
	return aValue(before, value) && !dated.MatchString(value) && !numbered.MatchString(lastWord(before))
}

const codeGone = "[one-time code removed]"

var rules = []rule{
	// A one-time code, named as such by the words around it. Anchoring on the
	// LABEL rather than on "a number of 6 digits" is what keeps invoice
	// totals, phone numbers and years out of the filter.
	// The code itself is matched CASE-SENSITIVELY, with (?-i:…) inside an
	// otherwise case-insensitive rule: a word is not a code.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b` + strong + `\b(?:` + sp + `+` + is + `)?` + gap + `(` + code + `)`),
		replacement: codeGone,
		group:       1,
		ok:          aValue,
	},
	// "Verification code for Acme: 482913", "votre code de connexion Acme est",
	// and small letters after "is".
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b` + strong + `\b` + mid + `{0,40}?` + verb + gap + `(` + said + `)`),
		replacement: codeGone,
		group:       1,
		ok:          undated,
	},
	// A bare "code:" with an explicit separator. Word-bounded, so "postcode:"
	// and "barcode:" do not match.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\bcode\b` + sp + `*[:=]` + gap + `(` + code + `)`),
		replacement: codeGone,
		group:       1,
		ok:          aValue,
	},
	// A code of capital letters alone, only where the label announces it: a
	// strong one with "is", ":" or "=" after it, the word "code" with ":" or
	// "=".
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b(?:` + strong + `\b(?:` + sp + `+` + is + `\b|` + sp + `*[:=])|code` + sp + `*[:=])` + gap + `((?-i:[A-Z]{4,10}))\b`),
		replacement: codeGone,
		group:       1,
	},
	// A bank's TAN only like this: Tan is also a family name.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`\bTAN` + sp + `*[:=]` + sp + `*([0-9]{6,8})\b`),
		replacement: codeGone,
		group:       1,
		ok:          nil,
	},
	// "Your code is 123456", "Your code for Acme is 123456", "Ihr Code lautet",
	// "Votre code Acme est". The word "code" alone is a weak label, so aCode
	// has the last word.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b` + whose + `\b` + mid + `{0,40}\bcode\b` + mid + `{0,40}?` + verb + gap + `(` + said + `)`),
		replacement: codeGone,
		group:       1,
		ok:          aCode,
	},
	// "Login code 123456" is above; this is "Acme code 123456", with nothing
	// between the two but a space.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\bcode` + sp + `+(` + digits + `)`),
		replacement: codeGone,
		group:       1,
		ok:          aCode,
	},
	// The same thing the other way round: the code first, the label after.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b((?-i:` + split + `|[0-9]{4,8}))` + sp + `+(?:is|est|ist|es)` + sp + `+` + whose + `\b(?:[^.\n]|\.\S){0,60}?\b` + noun + `\b`),
		replacement: codeGone,
		group:       1,
		ok:          aValue,
	},
	// "482913 Acme verification code", at the end of a line or a sentence.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?im)\b(` + digits + `)` + sp + `+(?:[^\s.]+` + sp + `+){0,2}` + strong + sp + `*(?:$|[.,;:!|\-–—])`),
		replacement: codeGone,
		group:       1,
		ok:          notNumbered,
	},
	// "123456 - your Acme code", where a reference number may stand as well.
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b(` + digits + `)` + sp + `*[-–—:|,]` + sp + `*(?:your|votre|ton|ihr|dein|su|tu)\b(?:[^.\n]|\.\S){0,40}?\b` + noun + `\b`),
		replacement: codeGone,
		group:       1,
		ok:          notNumbered,
	},
	// "Use 123456 to sign in."
	{
		name:        "one-time-code",
		re:          regexp.MustCompile(`(?i)\b(?:use|enter|type|utilisez|saisissez|entrez|verwenden sie|nutzen sie|geben sie)` + sp + `+(` + digits + `)` + sp + `+(?:to|as|in|on|pour|comme|um|ein|als|zum|zur)\b[^.\n]{0,40}?(?:sign|log|verif|confirm|authent|connect|connexion|vérif|identi|anmeld|best[äa]tig|einlog|\bcode\b)`),
		replacement: codeGone,
		group:       1,
		ok:          nil,
	},
	// A password quoted in the body. Rare, and catastrophic when it happens.
	{
		name:        "password",
		re:          regexp.MustCompile(`(?i)\b(?:password|passwort|mot de passe|contrase[ñn]a)\b\s*[:=]\s*(\S{6,64})`),
		replacement: "[password removed]",
		group:       1,
	},
	// "Your temporary password is 482913", "Your reset PIN is 4821": after
	// "is" there may as well be a word, so the value must have a digit.
	{
		name:        "password",
		re:          regexp.MustCompile(`(?i)\b(?:password|passwort|kennwort|mot de passe|contrase[ñn]a|pin)\b` + sp + `+` + is + gap + `([^\s<>"']{3,63}[^\s<>"'.,;:!?)])`),
		replacement: "[password removed]",
		group:       1,
		ok:          undated,
	},
	{
		name:        "password",
		re:          regexp.MustCompile(`(?i)\bpin\b` + sp + `*[:=]` + sp + `*([0-9]{4,8})\b`),
		replacement: "[password removed]",
		group:       1,
	},
	// A reset or magic link. Matched on the PATH, so an ordinary link to the
	// same host survives: the dangerous thing is the token in the URL, and
	// the path is what says the URL carries one.
	{
		name:        "auth-link",
		re:          regexp.MustCompile(`(?i)https?://[^\s<>"']*\b(?:reset[-_]?password|password[-_]?reset|forgot[-_]?password|set[-_]?password|magic[-_]?link|verify[-_]?email|email[-_]?verif\w*|confirm[-_]?email|activate[-_]?account|one[-_]?time[-_]?login|passwordless|signin[-_]?link|login[-_]?link|auth[/_-]callback|reinitialiser[-_]?mot[-_]?de[-_]?passe)\b[^\s<>"']*`),
		replacement: "[login link removed]",
	},
	// A one-click ACCOUNT ACTION link.
	//
	// Found by running a real inbox through the connector, not by thinking
	// about it: a Google security alert carries
	// accounts.google.com/AccountDisavow?adt=<token>, which takes an
	// irreversible action on the account in one click and which none of the
	// rules above matched. The dangerous links are not only the ones that log
	// you in; they are the ones that DO something.
	{
		name: "account-action-link",
		// No leading \b: the verb is often glued to another word in a path,
		// as in /AccountDisavow, so a word boundary before it never matches.
		re:          regexp.MustCompile(`(?i)https?://[^\s<>"']*(?:disavow|remove[-_]?account|close[-_]?account|delete[-_]?account|deactivate|revoke[-_]?(?:access|session|token|device)|report[-_]?(?:fraud|abuse)|confirm[-_]?(?:transfer|payment|transaction)|approve[-_]?(?:device|login|request))[^\s<>"']*`),
		replacement: "[account action link removed]",
	},
	// A URL carrying something that looks like a bearer token, whatever the
	// path says. Bounded to long high-entropy-ish values so ordinary query
	// strings are left alone.
	{
		name:        "token-link",
		re:          regexp.MustCompile(`(?i)https?://[^\s<>"']*[?&](?:token|access_token|id_token|auth|key|secret|otp|code|nonce|signature|sig|adt|confirmation)=[A-Za-z0-9._~+/=-]{20,}[^\s<>"']*`),
		replacement: "[link with a token removed]",
	},
	// Bearer tokens and API keys pasted into a body.
	{
		name:        "bearer",
		re:          regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}`),
		replacement: "[token removed]",
	},
	{
		name:        "api-key",
		re:          regexp.MustCompile(`\b(?:sk|pk|rk|api|ghp|gho|ghs|ghu|xoxb|xoxp|AKIA)[-_][A-Za-z0-9]{16,}\b`),
		replacement: "[api key removed]",
	},
	// A private key block. If one of these is ever in a mailbox the day is
	// already bad, but it must not also reach a model. A text may be cut
	// before the end of the block, or start inside it.
	{
		name:        "private-key",
		re:          regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)`),
		replacement: "[private key removed]",
	},
	{
		name:        "private-key",
		re:          regexp.MustCompile(`\A[A-Za-z0-9+/=\s\\]*-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`),
		replacement: "[private key removed]",
	},
}

// alone is a code with a line to itself, which is how most login mails show
// it. Nothing beside it says what it is: a label further away does.
var alone = regexp.MustCompile(`(?m)^[\s>*_"'«“|#\-]*\b(` + code + `)[\s*_"'»”|.]*$`)

// talk is a text saying that there is a code: before one with a line to
// itself, or in the title of the message it is in.
var talk = regexp.MustCompile(`(?i)\b(?:` + strong + `|` + whose + `\b` + mid + `{0,40}\bcode|(?:use|enter|type|with|copy|paste|following|folgende[nr]?|suivant)` + sp + `+(?:the|this|le|den)?` + sp + `*(?:following` + sp + `+)?code|code` + sp + `+(?:below|above|for|from|ci-dessous|suivant|unten|pour|für)|(?:temporary|new|reset|temporaire|neues)` + sp + `+(?:password|pin|passwort))\b|\bcode` + sp + `*(?:$|:)`)

const (
	// talkBefore and talkAfter are how far a label reaches to a code with a
	// line to itself.
	talkBefore = 600
	talkAfter  = 200
)

// span is one piece to take out, by its place in the original text.
type span struct {
	start, end int
	r          *rule
}

var aloneRule = rule{name: "one-time-code", replacement: codeGone}

// find is every piece to take out of s, in order and never overlapping.
// Every rule reads the original text, not what an earlier one left.
func find(s, about string) []span {
	var out []span
	for i := range rules {
		r := &rules[i]
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			start, end := m[0], m[1]
			if r.group > 0 {
				start, end = m[2*r.group], m[2*r.group+1]
			}
			if r.ok == nil || r.ok(s[max(0, start-lookBack):start], s[start:end]) {
				out = append(out, span{start, end, r})
			}
		}
	}
	out = append(out, findAlone(s, about)...)
	// Where two rules meet, the first to start names what was there, and the
	// piece covers both.
	slices.SortStableFunc(out, func(a, b span) int { return a.start - b.start })
	kept := out[:0]
	for _, sp := range out {
		if n := len(kept); n > 0 && sp.start < kept[n-1].end {
			kept[n-1].end = max(kept[n-1].end, sp.end)
			continue
		}
		kept = append(kept, sp)
	}
	return kept
}

func findAlone(s, about string) []span {
	lines := alone.FindAllStringSubmatchIndex(s, -1)
	if lines == nil {
		return nil
	}
	titled := len(talkIn(about)) > 0
	said := talkIn(s)
	var out []span
	for _, m := range lines {
		start, end := m[2], m[3]
		before, value := s[max(0, start-lookBack):start], s[start:end]
		if !notNumbered(before, value) || !codeSized(value) {
			continue
		}
		// The first label that is not too far before the code.
		i := sort.SearchInts(said, start-talkBefore)
		if titled || (i < len(said) && said[i] <= end+talkAfter) {
			out = append(out, span{start, end, &aloneRule})
		}
	}
	return out
}

// codeSized keeps two small numbers side by side, and a number longer than
// codes are, such as a time in seconds.
func codeSized(value string) bool {
	n := 0
	for _, c := range value {
		if c < '0' || c > '9' {
			if c != ' ' && c != '\u00a0' && c != '\u2009' && c != '\u202f' {
				return true // letters or hyphens: not a plain number
			}
			continue
		}
		n++
	}
	return n <= 8 && (n >= 6 || n == len(value))
}

// talkIn is where s says that there is a code, in order.
func talkIn(s string) []int {
	var out []int
	for _, m := range talk.FindAllStringIndex(s, -1) {
		if !isOther(s[max(0, m[0]-lookBack):m[1]]) {
			out = append(out, m[0])
		}
	}
	return out
}

// Apply strips credentials from body text.
//
// It is intentionally not clever. A classifier belongs after this, catching
// what patterns miss, but the deterministic pass runs first and alone is
// enough for the common shapes, and it can be read and argued with.
func Apply(s string) Result { return Part(s, 0, len(s), "") }

// around is how much of the text on both sides of a part is read with it.
// More than a long private key.
const around = 16 << 10

// Part is Apply for the part of s between from and to, read with what stands
// around it. Whoever chooses where a text is cut could otherwise cut between
// a code and the words that name it. A code across an edge is taken out
// whole. The places are those of s itself, moved back to the start of a
// character. about is the title of what s is the text of, when it has one.
//
// A rule keeps the words around a code ("Your verification code is [removed]"), because losing it would
// tell the agent less, not more.
func Part(s string, from, to int, about string) Result {
	from, to = charStart(s, from), charStart(s, to)
	if from >= to {
		return Result{}
	}
	low, high := charStart(s, from-around), charStart(s, to+around)
	var b strings.Builder
	var kinds []string
	count, last := 0, from
	for _, sp := range find(s[low:high], about) {
		start, end := max(sp.start+low, last), min(sp.end+low, to)
		if start >= end {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(sp.r.replacement)
		last = end
		count++
		kinds = append(kinds, sp.r.name)
	}
	b.WriteString(s[last:to])
	slices.Sort(kinds)
	return Result{Text: b.String(), Count: count, Kinds: slices.Compact(kinds)}
}

// Lookahead is how much more than it returns a connector reads of a text that
// it cuts itself, when the rest is not there to be read by Part.
const Lookahead = 512

func charStart(s string, i int) int {
	if i <= 0 {
		return 0
	}
	if i >= len(s) {
		return len(s)
	}
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

// Fields cleans short texts in place, such as a title or a name, and returns
// how much was removed. For what stands beside a body: the caller adds the
// number to the one it reports for the body.
func Fields(texts ...*string) int {
	n := 0
	for _, t := range texts {
		r := Apply(*t)
		*t = r.Text
		n += r.Count
	}
	return n
}

// Summary is a one-line note for the agent, so a redacted message reads as a
// login mail rather than as a message with a hole in it.
func (r Result) Summary() string {
	if r.Count == 0 {
		return ""
	}
	return fmt.Sprintf("[%d credential(s) removed by the connector before this reached the agent: %s]",
		r.Count, strings.Join(r.Kinds, ", "))
}
