// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ewsdrv

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/connectors/mail/internal/mail"
	"github.com/Privasys/connectors/sdk/ews/ewstest"
)

type msg struct{ id, subject, from, body, received, extra string }

// mailbox answers from a list of messages, newest first.
type mailbox struct {
	msgs     []msg
	requests []string
	content  string
}

var itemID = regexp.MustCompile(`<t:ItemId Id="([^"]+)"`)

func (b *mailbox) answer(op, req string) string {
	b.requests = append(b.requests, req)
	switch op {
	case "FindItem":
		var items string
		for _, m := range b.msgs {
			items += `<t:Message><t:ItemId Id="` + m.id + `" ChangeKey="c"/></t:Message>`
		}
		return ewstest.OK(op, `<m:RootFolder IncludesLastItemInRange="true"><t:Items>`+items+`</t:Items></m:RootFolder>`)
	case "GetItem":
		var out string
		for _, want := range itemID.FindAllStringSubmatch(req, -1) {
			found := false
			for _, m := range b.msgs {
				if m.id == want[1] {
					found = true
					out += ewstest.OK(op, `<m:Items><t:Message><t:ItemId Id="`+m.id+`" ChangeKey="c"/><t:Subject>`+m.subject+`</t:Subject>`+
						`<t:Body BodyType="Text">`+m.body+`</t:Body>`+m.extra+`<t:DateTimeReceived>`+m.received+`</t:DateTimeReceived><t:HasAttachments>true</t:HasAttachments>`+
						`<t:ConversationId Id="conv"/><t:From><t:Mailbox><t:Name>Bob</t:Name><t:EmailAddress>`+m.from+`</t:EmailAddress></t:Mailbox></t:From><t:IsRead>false</t:IsRead></t:Message></m:Items>`)
				}
			}
			if !found {
				out += ewstest.Error(op, "ErrorItemNotFound")
			}
		}
		return out
	case "GetConversationItems":
		return ewstest.OK(op, `<m:Conversation><t:ConversationNodes><t:ConversationNode><t:Items><t:Message><t:ItemId Id="old"/></t:Message></t:Items></t:ConversationNode>`+
			`<t:ConversationNode><t:Items><t:Message><t:ItemId Id="new"/></t:Message></t:Items></t:ConversationNode></t:ConversationNodes></m:Conversation>`)
	case "GetAttachment":
		return ewstest.OK(op, `<m:Attachments><t:FileAttachment><t:AttachmentId Id="att"/><t:Name>notes.txt</t:Name><t:Content>`+
			base64.StdEncoding.EncodeToString([]byte(b.content))+`</t:Content></t:FileAttachment></m:Attachments>`)
	}
	return ""
}

const attached = `<t:Attachments><t:FileAttachment><t:AttachmentId Id="att"/><t:Name>notes.txt</t:Name><t:ContentType>text/plain</t:ContentType><t:Size>5</t:Size><t:IsInline>false</t:IsInline></t:FileAttachment>` +
	`<t:FileAttachment><t:AttachmentId Id="logo"/><t:Name>logo.png</t:Name><t:Size>5</t:Size><t:IsInline>true</t:IsInline></t:FileAttachment>` +
	`<t:FileAttachment><t:AttachmentId Id="huge"/><t:Name>film.mp4</t:Name><t:Size>99999999</t:Size></t:FileAttachment></t:Attachments>`

func open(t *testing.T) (*Driver, *mailbox) {
	t.Helper()
	b := &mailbox{content: "hello", msgs: []msg{
		{"new", "Re: Offer &amp; terms", "bob@corp.example", "Fine by me.\r\n\r\n-----Original Message-----\r\nold text", "2026-12-30T10:00:05Z", attached},
		{"old", "Offer", "no-reply@corp.example", "Your verification code is 482913", "2026-12-30T09:00:00Z", ""},
	}}
	d, err := Open(ewstest.New(t, b.answer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, b
}

func TestListAndRead(t *testing.T) {
	d, b := open(t)
	ctx := context.Background()
	page, err := d.List(ctx, mail.ListOptions{Limit: 10, UnreadOnly: true, Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil || len(page.Headers) != 2 || page.Headers[0].Subject != "Re: Offer & terms" || page.Headers[0].From.Addr != "bob@corp.example" || !page.Headers[0].Unread {
		t.Fatalf("%+v %v", page, err)
	}
	if !page.Headers[0].Repliable || page.Headers[1].Repliable {
		t.Fatal("repliable")
	}
	if !strings.Contains(b.requests[0], "2026-12-01T00:00:00Z") || !strings.Contains(b.requests[0], "message:IsRead") ||
		!strings.Contains(b.requests[0], "<t:EmailAddress>ada@corp.example</t:EmailAddress>") {
		t.Fatalf("the window did not reach the server: %s", b.requests[0])
	}
	m, err := d.Get(ctx, page.Headers[0].ID, 0)
	if err != nil || m.Text != "Fine by me." {
		t.Fatalf("%q %v", m.Text, err)
	}
	if len(m.Attachments) != 2 || m.Attachments[0].Name != "notes.txt" {
		t.Fatalf("a picture inside the text is not an attachment: %+v", m.Attachments)
	}
	code, err := d.Get(ctx, page.Headers[1].ID, 0)
	if err != nil || strings.Contains(code.Text, "482913") || code.Redactions == 0 {
		t.Fatalf("a one-time code reached the agent: %q %v", code.Text, err)
	}
	if m, _ := d.Get(ctx, page.Headers[0].ID, 4); m.Text != "Fine" || !m.Truncated {
		t.Fatalf("%+v", m)
	}
	thread, err := d.Thread(ctx, page.Headers[0].ID, 0)
	if err != nil || len(thread) != 2 || thread[0].Subject != "Offer" {
		t.Fatalf("%+v %v", thread, err)
	}
	for _, id := range []string{"", "nonsense", encodeID("gone")} {
		if _, err := d.Get(ctx, id, 0); !errors.Is(err, mail.ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if _, err := d.List(ctx, mail.ListOptions{Folder: "Board minutes"}); !errors.Is(err, mail.ErrNotFound) {
		t.Errorf("an unknown folder: %v", err)
	}
}

func TestAttachmentOnlyFromTheMessageThatListsIt(t *testing.T) {
	d, b := open(t)
	ctx := context.Background()
	a, err := d.Attachment(ctx, encodeID("new"), "att")
	if err != nil || string(a.Data) != "hello" || a.Name != "notes.txt" {
		t.Fatalf("%+v %v", a, err)
	}
	before := len(b.requests)
	if _, err := d.Attachment(ctx, encodeID("old"), "att"); !errors.Is(err, mail.ErrNotFound) {
		t.Fatalf("an attachment of another message: %v", err)
	}
	if _, err := d.Attachment(ctx, encodeID("new"), "huge"); !errors.Is(err, mail.ErrTooLarge) {
		t.Fatalf("too large: %v", err)
	}
	for _, r := range b.requests[before:] {
		if strings.Contains(r, "<m:GetAttachment>") {
			t.Fatal("a refused attachment was fetched")
		}
	}
}

func TestChangesReportWhatArrivedOnce(t *testing.T) {
	pollEvery = 5 * time.Millisecond
	d, b := open(t)
	ctx := context.Background()
	got, cur, err := d.Changes(ctx, "", 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("the first call is from now: %v %v", got, err)
	}
	// Two that arrive in the very second of the newest one already seen.
	for i := range 2 {
		b.msgs = append([]msg{{id: fmt.Sprintf("n%d", i), received: "2026-12-30T10:00:05Z"}}, b.msgs...)
	}
	got, cur, err = d.Changes(ctx, cur, time.Second)
	if err != nil || len(got) != 2 || got[0].ID != encodeID("n0") || got[1].Kind != "arrived" {
		t.Fatalf("%v %v", got, err)
	}
	if got, _, err = d.Changes(ctx, cur, 20*time.Millisecond); err != nil || len(got) != 0 {
		t.Fatalf("reported twice: %v %v", got, err)
	}
	// A revoke ends a held call.
	done := make(chan struct{})
	go func() { _, _, _ = d.Changes(ctx, cur, time.Minute); close(done) }()
	time.Sleep(20 * time.Millisecond)
	_ = d.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a held call outlived Close")
	}
}

func TestEveryChangeIsRefused(t *testing.T) {
	d, b := open(t)
	ctx := context.Background()
	_, draft := d.CreateDraft(ctx, mail.Draft{ReplyTo: encodeID("new"), Body: "x"})
	for _, err := range []error{draft, d.SetLabels(ctx, "", nil, nil), d.MarkRead(ctx, "", true), d.DeleteDraft(ctx, "")} {
		if !errors.Is(err, mail.ErrReadOnly) {
			t.Errorf("%v", err)
		}
	}
	if len(b.requests) != 0 {
		t.Fatal("a refused change reached the server")
	}
}

// Reading an attachment holds what everyone shares, so it ends with its
// deadline whichever answer the server never gives.
func TestAttachmentEndsWithItsDeadline(t *testing.T) {
	b := &mailbox{content: "hello", msgs: []msg{{"new", "x", "bob@corp.example", "x", "2026-12-30T10:00:05Z", attached}}}
	var silentAt atomic.Value
	silentAt.Store("")
	over := make(chan struct{})
	d, err := Open(ewstest.New(t, func(op, request string) string {
		if op == silentAt.Load() {
			<-over
			return ""
		}
		return b.answer(op, request)
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(over); _ = d.Close() })
	for _, op := range []string{"GetItem", "GetAttachment"} {
		silentAt.Store(op)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		start := time.Now()
		_, err := d.Attachment(ctx, encodeID("new"), "att")
		cancel()
		if took := time.Since(start); err == nil || took > 2*time.Second {
			t.Errorf("silent at %s: %v after %v", op, err, took)
		}
	}
	silentAt.Store("")
	if a, err := d.Attachment(context.Background(), encodeID("new"), "att"); err != nil || string(a.Data) != "hello" {
		t.Fatalf("afterwards: %+v %v", a, err)
	}
}
