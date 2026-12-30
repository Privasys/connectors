// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/connectors/mail/internal/mail"
)

// titled is a mailbox where every title and name has a code in it.
type titled struct {
	*fakeDriver
}

func (t *titled) Search(context.Context, string, mail.ListOptions) (mail.Page, error) {
	return mail.Page{Headers: []mail.Header{t.msg.Header}}, nil
}
func (t *titled) Sent(context.Context, int, time.Time) ([]mail.Message, error) {
	return []mail.Message{t.msg}, nil
}

func TestTitlesAndNamesPassTheFilterInEveryTool(t *testing.T) {
	s, drv := newTestServer(t)
	coded := func(what string) string { return "482913 is your " + what + " code" }
	drv.msg = mail.Message{
		Header: mail.Header{ID: "m1", ThreadID: "t-482913", Repliable: true, Subject: coded("Acme"),
			From: mail.Address{Name: coded("sender"), Addr: "acme@example.com"},
			To:   []mail.Address{{Name: coded("reader"), Addr: "u@example.com"}},
			Cc:   []mail.Address{{Name: coded("copy"), Addr: "v@example.com"}}},
		Text: "hello", Redactions: 1,
		Attachments: []mail.Attachment{{Name: "code 482913.txt", Type: "text/plain", Part: "txt"}},
	}
	drv.attachments = map[string]mail.AttachmentData{
		"txt": {Attachment: drv.msg.Attachments[0], Data: []byte("Your code is 482913")},
		"msg": {Attachment: mail.Attachment{Name: "code 482913.eml", Type: "message/rfc822"}, Text: "Subject: " + coded("Acme") + "\n\n[one-time code removed]", Redactions: 1},
		"exe": {Attachment: mail.Attachment{Name: "code 482913.exe"}, Data: []byte("MZ")},
	}
	s.conns[poolKey("user-1", "u@example.com")].drv = &titled{drv}

	type counted struct {
		Redactions int `json:"redactions"`
	}
	for _, c := range []struct {
		tool, body, list string
		want             int // redactions of the answer, or of its first entry
	}{
		{"list_messages", `{}`, "headers", 4},
		{"search", `{"query":"x"}`, "headers", 4},
		{"get_message", `{"id":"m1"}`, "", 6},
		{"get_thread", `{"id":"m1"}`, "messages", 6},
		{"list_sent", `{}`, "messages", 6},
		{"get_attachment", `{"id":"m1","part":"txt"}`, "", 2},
		{"get_attachment", `{"id":"m1","part":"msg"}`, "", 3},
		{"get_attachment", `{"id":"m1","part":"exe"}`, "", 1},
	} {
		w := call(t, s, "/tools/"+c.tool, "user-1", c.body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.tool, w.Code, w.Body)
		}
		// The thread id is a coordinate, and stays whole.
		if strings.Contains(strings.ReplaceAll(w.Body.String(), "t-482913", ""), "482913") {
			t.Errorf("%s: %s", c.tool, w.Body)
		}
		raw := json.RawMessage(w.Body.Bytes())
		if c.list != "" {
			var lists map[string]json.RawMessage
			var entries []json.RawMessage
			if json.Unmarshal(raw, &lists) != nil || json.Unmarshal(lists[c.list], &entries) != nil || len(entries) != 1 {
				t.Fatalf("%s: %s", c.tool, w.Body)
			}
			raw = entries[0]
			if !strings.Contains(string(raw), "t-482913") {
				t.Errorf("%s: the thread id changed: %s", c.tool, raw)
			}
		}
		var got counted
		if err := json.Unmarshal(raw, &got); err != nil || got.Redactions != c.want {
			t.Errorf("%s: %d removed, want %d: %s", c.tool, got.Redactions, c.want, raw)
		}
	}
	// The mailbox's own data is as it was: a reply needs the real subject.
	if drv.msg.Subject != coded("Acme") || drv.msg.To[0].Name != coded("reader") || drv.msg.Attachments[0].Name != "code 482913.txt" {
		t.Errorf("the driver's data changed: %+v", drv.msg)
	}
}

// The caller chooses how much of an attachment comes back, not what is seen
// by the filter.
func TestAnAttachmentIsReadPastItsLimit(t *testing.T) {
	s, drv := newTestServer(t)
	text := "Hello. 482913 is your Acme verification code. Goodbye."
	drv.attachments = map[string]mail.AttachmentData{"txt": {Attachment: mail.Attachment{Name: "a.txt", Type: "text/plain"}, Data: []byte(text)}}
	for limit := 1; limit <= len(text); limit++ {
		w := call(t, s, "/tools/get_attachment", "user-1", fmt.Sprintf(`{"id":"m1","part":"txt","max_bytes":%d}`, limit))
		var got struct {
			Text      string `json:"text"`
			Truncated bool   `json:"truncated"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || strings.Contains(got.Text, "48") || got.Truncated != (limit < len(text)) {
			t.Fatalf("%d bytes: %s", limit, w.Body)
		}
	}
}
