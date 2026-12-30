// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package ewsdrv implements mail.Driver over a company's own Exchange
// server, read-only: every method that would change the mailbox refuses, and
// the client beneath (sdk/ews) has no request that could.
package ewsdrv

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Privasys/connectors/mail/internal/mail"
	"github.com/Privasys/connectors/mail/internal/mailtext"
	"github.com/Privasys/connectors/sdk/ews"
	"github.com/Privasys/connectors/sdk/feed"
	"github.com/Privasys/connectors/sdk/redact"
)

const (
	defaultBodyBytes = 16 << 10
	snippetLen       = 160
)

// pollEvery is how often a held change call asks the server, which has
// nothing to push to a client like this one. A variable so a test can
// shorten it.
var pollEvery = 20 * time.Second

// Driver is one mailbox.
type Driver struct{ c *ews.Client }

var _ mail.Driver = (*Driver)(nil)

// Open prepares the mailbox; the first call signs in.
func Open(cfg ews.Config) (*Driver, error) {
	c, err := ews.Open(cfg)
	if err != nil {
		return nil, err
	}
	return &Driver{c: c}, nil
}

func (d *Driver) Close() error { return d.c.Close() }

// ---------------------------------------------------------------- ids

const idPrefix = "ews1\x00"

func encodeID(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(idPrefix + id)) }

func decodeID(s string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	id, ok := strings.CutPrefix(string(raw), idPrefix)
	if err != nil || !ok || id == "" {
		return "", fmt.Errorf("%w: malformed id", mail.ErrNotFound)
	}
	return id, nil
}

// folders are the names an agent may use, in the words people use.
var folders = map[string]string{
	"": "inbox", "inbox": "inbox", "sent": "sentitems", "sent items": "sentitems", "drafts": "drafts",
	"junk": "junkemail", "junk email": "junkemail", "spam": "junkemail", "deleted": "deleteditems", "deleted items": "deleteditems",
	"trash": "deleteditems", "archive": "archive",
}

func folder(name string) (ews.Folder, error) {
	n, ok := folders[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return ews.Folder{}, fmt.Errorf("%w: this mailbox can list inbox, sent, drafts, junk, deleted and archive, not %q", mail.ErrNotFound, name)
	}
	return ews.Folder{Name: n}, nil
}

// ---------------------------------------------------------------- mapping

var headerFields = []string{"item:ItemClass", "item:Subject", "item:DateTimeReceived", "item:HasAttachments", "item:ConversationId",
	"message:From", "message:ToRecipients", "message:CcRecipients", "message:InternetMessageId", "message:IsRead"}

var bodyFields = append(append([]string{}, headerFields...), "item:Body", "item:Attachments")

func addr(m ews.Mailbox) mail.Address {
	a := mail.Address{Name: m.Name, Addr: m.Address}
	if !strings.Contains(a.Addr, "@") {
		a.Addr = "" // Exchange's own directory name, not an address
	}
	return a
}

func addrs(in []ews.Mailbox) []mail.Address {
	out := make([]mail.Address, 0, len(in))
	for _, m := range in {
		out = append(out, addr(m))
	}
	return out
}

func header(it ews.Item) mail.Header {
	h := mail.Header{
		ID: encodeID(it.ID.ID), ThreadID: it.Conversation.ID, MessageID: it.MessageID, Date: it.ReceivedAt(),
		To: addrs(it.To), Cc: addrs(it.Cc), Subject: it.Subject, Unread: !it.Read, HasAttach: it.HasAttachments,
	}
	if it.From != nil {
		h.From = addr(*it.From)
	}
	h.Repliable = mailtext.Repliable(h.From.Addr)
	return h
}

func attachments(it ews.Item) []mail.Attachment {
	var out []mail.Attachment
	for _, a := range it.Attachments.List {
		if a.ID.ID == "" || a.Inline {
			continue // a picture in the signature is not something sent
		}
		typ := a.Type
		if a.XMLName.Local == "ItemAttachment" {
			typ = "message/rfc822"
		}
		out = append(out, mail.Attachment{Name: a.Name, Type: typ, Size: a.Size, Part: a.ID.ID})
	}
	return out
}

func message(it ews.Item, maxBytes int) mail.Message {
	if maxBytes <= 0 {
		maxBytes = defaultBodyBytes
	}
	m := mail.Message{Header: header(it), Attachments: attachments(it)}
	m.HasAttach = len(m.Attachments) > 0
	body := it.Body.Text
	if strings.EqualFold(it.Body.Type, "HTML") {
		body = mailtext.HTMLToText(body)
	}
	if len(body) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(body[cut]) {
			cut--
		}
		body, m.Truncated = body[:cut], true
	}
	clean := redact.Apply(mailtext.OwnText(body))
	m.Text, m.Redactions = clean.Text, clean.Count
	if s := clean.Summary(); s != "" {
		m.Text = s + "\n\n" + m.Text
	}
	m.Snippet = mailtext.Snippet(m.Text, snippetLen)
	return m
}

// known gives the client's errors the connector's meaning.
func known(err error) error {
	if errors.Is(err, ews.ErrNotFound) {
		return fmt.Errorf("%w: %v", mail.ErrNotFound, err)
	}
	if errors.Is(err, ews.ErrTooLarge) {
		return fmt.Errorf("%w: %v", mail.ErrUnreadable, err)
	}
	return err
}

func raws(ids []ews.ItemID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.ID
	}
	return out
}

// headers reads the listing's items, keeping the listing's order.
func (d *Driver) headers(ctx context.Context, ids []ews.ItemID) (mail.Page, error) {
	var page mail.Page
	if len(ids) == 0 {
		return page, nil
	}
	items, missing, err := d.c.GetItems(ctx, raws(ids), headerFields)
	if err != nil {
		return page, known(err)
	}
	for _, it := range items {
		page.Headers = append(page.Headers, header(it))
	}
	for _, id := range missing {
		page.Unreadable = append(page.Unreadable, encodeID(id))
	}
	return page, nil
}

// ---------------------------------------------------------------- reading

func (d *Driver) List(ctx context.Context, o mail.ListOptions) (mail.Page, error) {
	f, err := folder(o.Folder)
	if err != nil {
		return mail.Page{}, err
	}
	limit := o.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	offset, _ := strconv.Atoi(o.Cursor)
	ids, next, err := d.c.FindItems(ctx, f, ews.Find{Offset: max(offset, 0), Limit: limit, Since: o.Since, UnreadOnly: o.UnreadOnly})
	if err != nil {
		return mail.Page{}, known(err)
	}
	page, err := d.headers(ctx, ids)
	if next > 0 {
		page.Cursor = strconv.Itoa(next)
	}
	return page, err
}

// Search asks Exchange's own index, which covers the whole mailbox's
// history.
func (d *Driver) Search(ctx context.Context, query string, o mail.ListOptions) (mail.Page, error) {
	f, err := folder(o.Folder)
	if err != nil {
		return mail.Page{}, err
	}
	limit := o.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	ids, _, err := d.c.FindItems(ctx, f, ews.Find{Limit: limit, Query: query})
	if err != nil {
		return mail.Page{}, known(err)
	}
	page, err := d.headers(ctx, ids)
	if err != nil {
		return page, err
	}
	// A search cannot carry these two, so they are applied to its hits.
	kept := page.Headers[:0]
	for _, h := range page.Headers {
		if h.Date.Before(o.Since) || (o.UnreadOnly && !h.Unread) {
			continue
		}
		kept = append(kept, h)
	}
	page.Headers = kept
	return page, nil
}

func (d *Driver) item(ctx context.Context, id string, fields []string) (ews.Item, error) {
	raw, err := decodeID(id)
	if err != nil {
		return ews.Item{}, err
	}
	items, _, err := d.c.GetItems(ctx, []string{raw}, fields)
	if err != nil {
		return ews.Item{}, known(err)
	}
	if len(items) == 0 {
		return ews.Item{}, mail.ErrNotFound
	}
	return items[0], nil
}

func (d *Driver) Get(ctx context.Context, id string, maxBytes int) (mail.Message, error) {
	it, err := d.item(ctx, id, bodyFields)
	if err != nil {
		return mail.Message{}, err
	}
	return message(it, maxBytes), nil
}

// Thread is the conversation as Exchange holds it, across folders. When it
// will not say, the message alone is the answer rather than an error.
func (d *Driver) Thread(ctx context.Context, id string, maxBytes int) ([]mail.Message, error) {
	root, err := d.item(ctx, id, bodyFields)
	if err != nil {
		return nil, err
	}
	alone := []mail.Message{message(root, maxBytes)}
	if root.Conversation.ID == "" {
		return alone, nil
	}
	ids, err := d.c.Conversation(ctx, root.Conversation.ID)
	if err != nil || len(ids) == 0 {
		return alone, nil
	}
	items, _, err := d.c.GetItems(ctx, ids, bodyFields)
	if err != nil || len(items) == 0 {
		return alone, nil
	}
	out := make([]mail.Message, 0, len(items))
	for _, it := range items {
		out = append(out, message(it, maxBytes))
	}
	return out, nil
}

func (d *Driver) Sent(ctx context.Context, limit int, since time.Time) ([]mail.Message, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	var out []mail.Message
	for offset := 0; offset < limit; {
		ids, next, err := d.c.FindItems(ctx, ews.Folder{Name: "sentitems"}, ews.Find{Offset: offset, Limit: min(100, limit-offset), Since: since})
		if err != nil {
			return nil, known(err)
		}
		items, _, err := d.c.GetItems(ctx, raws(ids), bodyFields)
		if err != nil {
			return nil, known(err)
		}
		for _, it := range items {
			m := message(it, defaultBodyBytes)
			if m.Text != "" { // a forward with nothing added is not a sample
				out = append(out, m)
			}
		}
		if next == 0 {
			break
		}
		offset = next
	}
	return out, nil
}

// Attachment reads one attachment of one message. The part must be one the
// message lists: an attachment id alone does not say what it came from.
func (d *Driver) Attachment(ctx context.Context, id, part string) (mail.AttachmentData, error) {
	it, err := d.item(ctx, id, []string{"item:Attachments"})
	if err != nil {
		return mail.AttachmentData{}, err
	}
	for _, a := range attachments(it) {
		if a.Part != part {
			continue
		}
		if a.Size > ews.MaxAttachment {
			return mail.AttachmentData{Attachment: a}, mail.ErrTooLarge
		}
		got, data, err := d.c.GetAttachment(ctx, part)
		if errors.Is(err, ews.ErrTooLarge) {
			return mail.AttachmentData{Attachment: a}, mail.ErrTooLarge
		}
		if err != nil {
			return mail.AttachmentData{Attachment: a}, known(err)
		}
		out := mail.AttachmentData{Attachment: a, Data: data}
		if got.Message != nil {
			m := message(*got.Message, maxAttachedMessage)
			out.Text = "From: " + m.From.Name + " <" + m.From.Addr + ">\nSubject: " + m.Subject + "\n\n" + m.Text
		}
		return out, nil
	}
	return mail.AttachmentData{}, fmt.Errorf("%w: the message has no attachment with that part", mail.ErrNotFound)
}

const maxAttachedMessage = 256 << 10

// ---------------------------------------------------------------- changes

// The cursor is the arrival time of the newest message seen, by the SERVER's
// clock, and a short hash of each message seen in the two minutes before it.
// Exchange keeps arrival times to the second and may file a message slightly
// late, so the window is read again each time and what was seen is skipped.
type cursor struct {
	V    int      `json:"v"`
	At   int64    `json:"at"`
	Seen []uint64 `json:"seen,omitempty"`
}

const (
	overlap   = 2 * time.Minute
	cursorTag = "ews:"
	// maxRecent bounds one look: more than this in one go is reported as
	// its newest part, and a listing shows the rest.
	maxRecent = 1000
)

func (c cursor) encode() string {
	b, _ := json.Marshal(c)
	return cursorTag + base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (cursor, bool) {
	rest, ok := strings.CutPrefix(s, cursorTag)
	if !ok {
		return cursor{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	var c cursor
	if err != nil || json.Unmarshal(raw, &c) != nil || c.V != 1 || c.At <= 0 {
		return cursor{}, false
	}
	return c, true
}

func hash(id string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	return binary.BigEndian.Uint64(h.Sum(nil))
}

// recent reads the inbox from `from` on, newest first.
func (d *Driver) recent(ctx context.Context, from time.Time) ([]ews.Item, error) {
	var out []ews.Item
	for offset := 0; offset < maxRecent; {
		ids, next, err := d.c.FindItems(ctx, ews.Folder{Name: "inbox"}, ews.Find{Offset: offset, Limit: 200, Since: from})
		if err != nil {
			return nil, err
		}
		items, _, err := d.c.GetItems(ctx, raws(ids), []string{"item:DateTimeReceived"})
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			if !it.ReceivedAt().Before(from) {
				out = append(out, it)
			}
		}
		if next == 0 {
			break
		}
		offset = next
	}
	return out, nil
}

func advance(at time.Time, items []ews.Item) cursor {
	for _, it := range items {
		if t := it.ReceivedAt(); t.After(at) {
			at = t
		}
	}
	c := cursor{V: 1, At: at.Unix()}
	for _, it := range items {
		if !it.ReceivedAt().Before(at.Add(-overlap)) {
			c.Seen = append(c.Seen, hash(it.ID.ID))
		}
	}
	return c
}

// baseline is "from now": the newest message there is.
func (d *Driver) baseline(ctx context.Context) (cursor, error) {
	ids, _, err := d.c.FindItems(ctx, ews.Folder{Name: "inbox"}, ews.Find{Limit: 1})
	if err != nil {
		return cursor{}, err
	}
	at := time.Now().Add(-24 * time.Hour) // an empty inbox: anything is new
	if len(ids) == 1 {
		items, _, err := d.c.GetItems(ctx, raws(ids), []string{"item:DateTimeReceived"})
		if err != nil {
			return cursor{}, err
		}
		if len(items) == 1 && !items[0].ReceivedAt().IsZero() {
			at = items[0].ReceivedAt()
		}
	}
	items, err := d.recent(ctx, at.Add(-overlap))
	if err != nil {
		return cursor{}, err
	}
	return advance(at, items), nil
}

func (d *Driver) Changes(ctx context.Context, since string, wait time.Duration) ([]mail.Change, string, error) {
	ctx, cancel := d.c.Bind(ctx)
	defer cancel()
	state, ok := decodeCursor(since)
	if !ok {
		fresh, err := d.baseline(ctx)
		if err != nil {
			return nil, since, known(err)
		}
		state = fresh
		if wait <= 0 {
			return nil, state.encode(), nil
		}
	}
	var changes []mail.Change
	_, err := feed.Poll(ctx, wait, pollEvery, func(ctx context.Context) (bool, error) {
		at := time.Unix(state.At, 0)
		items, err := d.recent(ctx, at.Add(-overlap))
		if err != nil {
			return false, err
		}
		seen := map[uint64]bool{}
		for _, h := range state.Seen {
			seen[h] = true
		}
		for i := len(items) - 1; i >= 0; i-- { // oldest first
			if id := items[i].ID.ID; !seen[hash(id)] {
				changes = append(changes, mail.Change{ID: encodeID(id), Kind: "arrived"})
			}
		}
		if len(items) > 0 {
			state = advance(at, items)
		}
		return len(changes) > 0, nil
	})
	if err != nil {
		return nil, since, known(err)
	}
	return changes, state.encode(), nil
}

// ---------------------------------------------------------------- writing

func (d *Driver) SetLabels(context.Context, string, []string, []string) error {
	return mail.ErrReadOnly
}
func (d *Driver) MarkRead(context.Context, string, bool) error { return mail.ErrReadOnly }
func (d *Driver) CreateDraft(context.Context, mail.Draft) (mail.DraftRef, error) {
	return mail.DraftRef{}, mail.ErrReadOnly
}
func (d *Driver) DeleteDraft(context.Context, string) error { return mail.ErrReadOnly }
