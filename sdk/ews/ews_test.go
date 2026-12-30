// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package ews

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The published example of MS-NLMP 4.2.4.
func TestNTLMv2MatchesThePublishedExample(t *testing.T) {
	var server, client [8]byte
	copy(server[:], unhex(t, "0123456789abcdef"))
	copy(client[:], unhex(t, "aaaaaaaaaaaaaaaa"))
	info := unhex(t, "02000c0044006f006d00610069006e00 01000c0053006500720076006500720000000000")
	key := ntowfv2("Domain", "User", "Password")
	if got := hex.EncodeToString(key); got != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTOWFv2 = %s", got)
	}
	nt, session := ntlmv2Response(key, server, client, make([]byte, 8), info)
	if got := hex.EncodeToString(nt[:16]); got != "68cd0ab851e51c96aabc927bebef6a1c" {
		t.Fatalf("NTProofStr = %s", got)
	}
	if got := hex.EncodeToString(session); got != "8de40ccadbc14a82f15cb0ad0de95ca3" {
		t.Fatalf("SessionBaseKey = %s", got)
	}
	if got := hex.EncodeToString(hmacMD5(key, server[:], client[:])); got != "86c35097ac9cec102554764a57cccc19" {
		t.Fatalf("LMv2 = %s", got)
	}
}

func challengeBytes(info []byte) []byte {
	m := make([]byte, 56)
	copy(m, ntlmSignature)
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint32(m[20:], clientFlags)
	copy(m[24:], "8bytes!!")
	binary.LittleEndian.PutUint16(m[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(m[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(m[44:], 56)
	return append(m, info...)
}

func pair(id uint16, v []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, id)
	return append(binary.LittleEndian.AppendUint16(b, uint16(len(v))), v...)
}

func TestAMalformedChallengeIsRefused(t *testing.T) {
	good := challengeBytes(append(pair(2, utf16le("CORP")), 0, 0, 0, 0))
	if _, err := parseChallenge(good); err != nil {
		t.Fatal(err)
	}
	for n := range good {
		_, _ = parseChallenge(good[:n]) // never a panic
	}
	for name, raw := range map[string][]byte{
		"empty": nil, "no target information": challengeBytes(nil),
		"unterminated": challengeBytes(pair(2, utf16le("CORP"))),
		"overlong":     challengeBytes([]byte{2, 0, 0xff, 0xff, 1, 2}),
	} {
		if _, err := parseChallenge(raw); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	far := bytes.Clone(good)
	binary.LittleEndian.PutUint32(far[44:], 0xffffffff)
	if _, err := parseChallenge(far); err == nil {
		t.Error("an offset past the end was accepted")
	}
}

func FuzzParseChallenge(f *testing.F) {
	f.Add(challengeBytes(append(pair(2, utf16le("CORP")), 0, 0, 0, 0)))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if c, err := parseChallenge(b); err == nil {
			authenticateMessage(negotiateMessage(), c, ntlmInput{user: "u", password: "p", host: "h"})
		}
	})
}

// exchange is a server that checks an NTLM sign-in the way Exchange does,
// channel binding and integrity code included, per connection.
type exchange struct {
	t        *testing.T
	password string
	basic    bool
	answer   func(body string) string

	mu        sync.Mutex
	signedIn  map[string]bool
	bodies    []string
	tries     int
	passwords int
	server    *httptest.Server
}

func newExchange(t *testing.T, password string, answer func(string) string) *exchange {
	e := &exchange{t: t, password: password, answer: answer, signedIn: map[string]bool{}}
	e.server = httptest.NewTLSServer(e)
	t.Cleanup(e.server.Close)
	return e
}

func (e *exchange) client(t *testing.T, user, password string) *Client {
	t.Helper()
	tr := NewTransport()
	tr.DialContext = nil
	tr.TLSClientConfig.RootCAs = e.server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c, err := Open(Config{Endpoint: "https://example.com", Mailbox: "ada@corp.example", User: user, Password: password, Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	c.cfg.Endpoint = e.server.URL + "/EWS/Exchange.asmx"
	return c
}

func (e *exchange) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	e.mu.Lock()
	defer e.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if e.basic {
		if auth != "" {
			e.passwords++
		}
		if u, p, ok := r.BasicAuth(); !ok || u != `CORP\ada` || p != e.password {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	} else if !e.signedIn[r.RemoteAddr] {
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "NTLM "))
		info := append(pair(2, utf16le("CORP")), pair(avTimestamp, filetime(time.Now()))...)
		ch := challengeBytes(append(info, 0, 0, 0, 0))
		switch {
		case len(raw) == 32:
			w.Header().Set("WWW-Authenticate", "NTLM "+base64.StdEncoding.EncodeToString(ch))
			w.WriteHeader(http.StatusUnauthorized)
			// The same challenge has to be seen by the check below.
			e.bodies = append(e.bodies, "challenge:"+string(ch))
			return
		case len(raw) > 88 && e.check(raw):
			e.tries++
			e.signedIn[r.RemoteAddr] = true
		case len(raw) > 88:
			e.tries++
			w.WriteHeader(http.StatusUnauthorized)
			return
		default:
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", "NTLM")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	e.bodies = append(e.bodies, string(body))
	w.Header().Set("Content-Type", "text/xml")
	_, _ = io.WriteString(w, e.answer(string(body)))
}

func (e *exchange) check(msg []byte) bool {
	field := func(at int) []byte {
		n, off := int(binary.LittleEndian.Uint16(msg[at:])), int(binary.LittleEndian.Uint32(msg[at+4:]))
		return msg[off : off+n]
	}
	var ch []byte
	for _, b := range e.bodies {
		if s, ok := strings.CutPrefix(b, "challenge:"); ok {
			ch = []byte(s)
		}
	}
	nt := field(20)
	key := ntowfv2("CORP", "ada", e.password)
	if !bytes.Equal(field(28), utf16le("CORP")) || !bytes.Equal(nt[:16], hmacMD5(key, ch[24:32], nt[16:])) {
		return false
	}
	if !bytes.Contains(nt, append([]byte{avChannel, 0, 16, 0}, channelBinding(e.server.Certificate())...)) {
		e.t.Error("the sign-in is not bound to this TLS connection")
	}
	clear := bytes.Clone(msg)
	copy(clear[72:88], make([]byte, 16))
	if !bytes.Equal(msg[72:88], hmacMD5(hmacMD5(key, nt[:16]), negotiateMessage(), ch, clear)) {
		e.t.Error("the message integrity code is wrong")
	}
	return true
}

func envelope(op, inner string) string {
	return `<?xml version="1.0"?><s:Envelope xmlns:s="` + nsSoap + `"><s:Header/><s:Body><m:` + op + `Response xmlns:m="` + nsMessages + `" xmlns:t="` + nsTypes +
		`"><m:ResponseMessages>` + inner + `</m:ResponseMessages></m:` + op + `Response></s:Body></s:Envelope>`
}

const foundOne = `<m:FindItemResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>` +
	`<m:RootFolder IndexedPagingOffset="1" TotalItemsInView="9" IncludesLastItemInRange="false"><t:Items><t:Message><t:ItemId Id="A&amp;1" ChangeKey="k"/></t:Message></t:Items></m:RootFolder></m:FindItemResponseMessage>`

func TestSignsInOncePerConnection(t *testing.T) {
	e := newExchange(t, "pässword", func(string) string { return envelope("FindItem", foundOne) })
	c := e.client(t, `CORP\ada`, "pässword")
	defer c.Close()
	for range 3 {
		ids, next, err := c.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1})
		if err != nil || len(ids) != 1 || ids[0].ID != "A&1" || next != 1 {
			t.Fatalf("%v %d %v", ids, next, err)
		}
	}
	if len(e.signedIn) != 1 {
		t.Fatalf("signed in on %d connections", len(e.signedIn))
	}
	wrong := e.client(t, `CORP\ada`, "other")
	defer wrong.Close()
	if _, _, err := wrong.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1}); !errors.Is(err, ErrLogin) {
		t.Fatalf("a wrong password, beside a signed-in client: %v", err)
	}
}

func TestBasicOnlyWhereNothingBetterIsOffered(t *testing.T) {
	e := newExchange(t, "pw", func(string) string { return envelope("FindItem", foundOne) })
	e.basic = true
	c := e.client(t, `CORP\ada`, "pw")
	defer c.Close()
	if _, _, err := c.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1}); !errors.Is(err, ErrBasicOnly) || e.passwords != 0 {
		t.Fatalf("the password was sent without the holder's word: %v, %d", err, e.passwords)
	}
	c.cfg.AllowBasic = true
	if _, _, err := c.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1}); err != nil {
		t.Fatal(err)
	}
}

// A directory locks an account after a few wrong passwords: one refusal is
// the last try this client makes.
func TestARefusedSignInIsNeverRetried(t *testing.T) {
	e := newExchange(t, "pw", func(string) string { return envelope("FindItem", foundOne) })
	c := e.client(t, `CORP\ada`, "old password")
	defer c.Close()
	for range 5 {
		if _, _, err := c.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1}); !errors.Is(err, ErrLogin) {
			t.Fatal(err)
		}
	}
	if e.tries != 1 {
		t.Fatalf("%d sign-ins were tried with a refused password", e.tries)
	}
}

func TestCloseEndsACallAndEveryLaterOne(t *testing.T) {
	in, out := make(chan struct{}), make(chan struct{})
	e := newExchange(t, "pw", func(string) string { close(in); <-out; return envelope("FindItem", foundOne) })
	defer close(out)
	c := e.client(t, `CORP\ada`, "pw")
	done := make(chan error, 1)
	go func() {
		_, _, err := c.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1})
		done <- err
	}()
	<-in
	_ = c.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the call outlived Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the call")
	}
	if _, _, err := c.FindItems(context.Background(), Folder{Name: "inbox"}, Find{Limit: 1}); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

// Read-only is a property of the code: no operation that changes a mailbox
// may be named in this package or in the drivers over it, and every request
// is written in this package.
func TestNoWriteOperationIsNamed(t *testing.T) {
	writes := regexp.MustCompile(`(Create|Update|Delete|Send|Move|Copy|Empty|Archive|Upload|Export|Import|Add|Remove|Set|Mark|Apply|Install|Uninstall|Disable|Subscribe)(All)?` +
		`(Item|Folder|Attachment|Managed|Delegate|User|InboxRules|Conversation|AsJunk|App|Distribution|ImGroup|ImContact|Hold|Notification|Rights)`)
	request := regexp.MustCompile(`<m:(Find|Get)[A-Z]`)
	if !writes.MatchString("<m:DeleteItem>") || !writes.MatchString("MarkAllItemsAsRead") {
		t.Fatal("the check matches nothing, so it is broken")
	}
	requests := 0
	for _, dir := range []string{".", "../../mail/internal/ewsdrv", "../../calendar/internal/ewsdrv"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		if len(files) < 2 {
			t.Fatalf("%s holds no source to check", dir)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if m := writes.FindString(string(src)); m != "" {
				t.Errorf("%s names %s", f, m)
			}
			if dir != "." && strings.Contains(string(src), "<m:") {
				t.Errorf("%s writes a request of its own", f)
			}
			requests += len(request.FindAllString(string(src), -1))
		}
	}
	if requests == 0 {
		t.Fatal("the check no longer sees any request")
	}
}

// What a caller passes in is data in the request, never markup.
func TestRequestsEscapeWhatTheyCarry(t *testing.T) {
	e := newExchange(t, "pw", func(string) string { return envelope("FindItem", foundOne) })
	c := e.client(t, `CORP\ada`, "pw")
	defer c.Close()
	evil := `"/></t:x><m:DeleteItem>`
	_, _, _ = c.FindItems(context.Background(), Folder{ID: evil}, Find{Limit: 1, Query: evil})
	_, _, _ = c.GetItems(context.Background(), []string{evil}, []string{"item:Subject"})
	_, _, _ = c.GetAttachment(context.Background(), evil)
	_, _ = c.Conversation(context.Background(), evil)
	seen := 0
	for _, b := range e.bodies {
		if strings.HasPrefix(b, "challenge:") {
			continue
		}
		seen++
		if strings.Contains(b, "<m:DeleteItem>") {
			t.Fatalf("a value became markup: %s", b)
		}
	}
	if seen != 4 {
		t.Fatalf("%d requests reached the server", seen)
	}
}

func TestRefusalsKeepTheirMeaning(t *testing.T) {
	code := ""
	e := newExchange(t, "pw", func(string) string {
		return envelope("GetItem", `<m:GetItemResponseMessage ResponseClass="Error"><m:MessageText>no</m:MessageText><m:ResponseCode>`+code+`</m:ResponseCode><m:Items/></m:GetItemResponseMessage>`)
	})
	c := e.client(t, `CORP\ada`, "pw")
	defer c.Close()
	for want, codes := range map[error][]string{ErrNotFound: {"ErrorItemNotFound", "ErrorInvalidIdMalformed"}, ErrDenied: {"ErrorAccessDenied"}} {
		for _, code = range codes {
			if _, _, err := c.GetItems(context.Background(), []string{"x"}, []string{"item:Subject"}); !errors.Is(err, want) {
				t.Errorf("%s: %v", code, err)
			}
		}
	}
}

func TestAnAnswerPastTheBoundIsRefused(t *testing.T) {
	e := newExchange(t, "pw", func(string) string { return strings.Repeat("x", 2048) })
	c := e.client(t, `CORP\ada`, "pw")
	defer c.Close()
	if err := c.call(context.Background(), "<x/>", 1024, &struct{}{}); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if err := c.call(context.Background(), "<x/>", 4096, &struct{}{}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("an answer that is not XML: %v", err)
	}
}

func TestOnlyPublicAddresses(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
		"255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "fd20:ce::254"} {
		if public(netip.MustParseAddr(s)) {
			t.Errorf("%s passes as public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111"} {
		if !public(netip.MustParseAddr(s)) {
			t.Errorf("%s is refused", s)
		}
	}
	if publicOnly("tcp4", "8.8.8.8:443", nil) != nil || publicOnly("tcp4", "8.8.8.8:8443", nil) == nil {
		t.Error("only port 443")
	}
	// The dialler itself, on a name that resolves inside.
	if _, err := guardedDial(context.Background(), "tcp", "localhost:443"); !errors.Is(err, ErrBlocked) {
		t.Errorf("localhost: %v", err)
	}
}

func TestEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"mail.corp.example":                                "https://mail.corp.example/EWS/Exchange.asmx",
		"https://Mail.corp.example/":                       "https://mail.corp.example/EWS/Exchange.asmx",
		"https://mail.corp.example:443/ews/exchange.asmx?": "https://mail.corp.example/ews/exchange.asmx",
	} {
		if u, err := Endpoint(in); err != nil || u.String() != want {
			t.Errorf("%s: %v %v", in, u, err)
		}
	}
	for _, in := range []string{"http://mail.corp.example", "https://u:p@mail.corp.example", "mail.corp.example:25", "", "https://"} {
		if _, err := Endpoint(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestFindRecognisesExchangeWithoutSigningIn(t *testing.T) {
	e := newExchange(t, "pw", nil)
	if !probeWith(context.Background(), e.server.Client(), e.server.URL) {
		t.Fatal("a server asking for NTLM was not recognised")
	}
	if len(e.bodies) != 0 {
		t.Fatal("the probe started a sign-in")
	}
	f := &Finder{Probe: func(_ context.Context, u string) bool {
		return strings.Contains(u, "//mail.") || strings.Contains(u, "//owa.")
	}}
	if got := f.Find(context.Background(), "corp.example"); got != "https://mail.corp.example/EWS/Exchange.asmx" {
		t.Fatal(got)
	}
	if got := f.Find(context.Background(), "corp.example/x"); got != "" {
		t.Fatal(got)
	}
}
