// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package ews

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Folder names a folder: one of Exchange's own names ("inbox", "sentitems",
// "calendar"), in the client's mailbox, or an id from a listing.
type Folder struct{ Name, ID string }

func (c *Client) folder(f Folder) string {
	if f.ID != "" {
		return `<t:FolderId Id="` + esc(f.ID) + `"/>`
	}
	return `<t:DistinguishedFolderId Id="` + esc(f.Name) + `"><t:Mailbox><t:EmailAddress>` + esc(c.cfg.Mailbox) +
		`</t:EmailAddress></t:Mailbox></t:DistinguishedFolderId>`
}

// The shapes Exchange answers with, the fields the connectors read.
type (
	Mailbox struct {
		Name    string `xml:"Name"`
		Address string `xml:"EmailAddress"`
		Routing string `xml:"RoutingType"`
	}
	Attendee struct {
		Mailbox  Mailbox `xml:"Mailbox"`
		Response string  `xml:"ResponseType"`
	}
	ItemID struct {
		ID        string `xml:"Id,attr"`
		ChangeKey string `xml:"ChangeKey,attr"`
	}
	Attachment struct {
		XMLName xml.Name
		ID      struct {
			ID string `xml:"Id,attr"`
		} `xml:"AttachmentId"`
		Name    string `xml:"Name"`
		Type    string `xml:"ContentType"`
		Size    int64  `xml:"Size"`
		Inline  bool   `xml:"IsInline"`
		Content string `xml:"Content"`
		// Message is set when what is attached is another message.
		Message *Item `xml:"Message"`
	}
	Item struct {
		XMLName xml.Name
		ID      ItemID `xml:"ItemId"`
		Class   string `xml:"ItemClass"`
		Subject string `xml:"Subject"`
		Body    struct {
			Type string `xml:"BodyType,attr"`
			Text string `xml:",chardata"`
		} `xml:"Body"`
		Received       string `xml:"DateTimeReceived"`
		HasAttachments bool   `xml:"HasAttachments"`
		Attachments    struct {
			List []Attachment `xml:",any"`
		} `xml:"Attachments"`
		Conversation ItemID `xml:"ConversationId"`

		From      *Mailbox  `xml:"From>Mailbox"`
		To        []Mailbox `xml:"ToRecipients>Mailbox"`
		Cc        []Mailbox `xml:"CcRecipients>Mailbox"`
		MessageID string    `xml:"InternetMessageId"`
		Read      bool      `xml:"IsRead"`

		Start          string      `xml:"Start"`
		End            string      `xml:"End"`
		StartWallClock string      `xml:"StartWallClock"`
		EndWallClock   string      `xml:"EndWallClock"`
		AllDay         bool        `xml:"IsAllDayEvent"`
		Busy           string      `xml:"LegacyFreeBusyStatus"`
		Location       string      `xml:"Location"`
		Cancelled      bool        `xml:"IsCancelled"`
		CalendarType   string      `xml:"CalendarItemType"`
		MyResponse     string      `xml:"MyResponseType"`
		Organizer      *Mailbox    `xml:"Organizer>Mailbox"`
		Required       []Attendee  `xml:"RequiredAttendees>Attendee"`
		Optional       []Attendee  `xml:"OptionalAttendees>Attendee"`
		JoinURL        string      `xml:"JoinOnlineMeetingUrl"`
		Recurrence     *Recurrence `xml:"Recurrence"`
	}
	// Recurrence is a series' rule: the element that names the pattern, and
	// the one that names its range.
	Recurrence struct {
		Parts []RecurrencePart `xml:",any"`
	}
	RecurrencePart struct {
		XMLName    xml.Name
		Interval   int    `xml:"Interval"`
		DaysOfWeek string `xml:"DaysOfWeek"`
		DayOfMonth int    `xml:"DayOfMonth"`
		WeekIndex  string `xml:"DayOfWeekIndex"`
		Month      string `xml:"Month"`
		EndDate    string `xml:"EndDate"`
		Count      int    `xml:"NumberOfOccurrences"`
	}
	// CalendarFolder is one calendar.
	CalendarFolder struct {
		ID   ItemID `xml:"FolderId"`
		Name string `xml:"DisplayName"`
	}
)

// ReceivedAt is when the message arrived, zero when the server did not say.
func (i Item) ReceivedAt() time.Time { return ParseTime(i.Received) }

// ParseTime reads an xs:dateTime, UTC when it names no zone.
func ParseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

type message struct {
	Class string `xml:"ResponseClass,attr"`
	Code  string `xml:"ResponseCode"`
	Text  string `xml:"MessageText"`
	Root  struct {
		Last  bool `xml:"IncludesLastItemInRange,attr"`
		Next  int  `xml:"IndexedPagingOffset,attr"`
		Items struct {
			List []Item `xml:",any"`
		} `xml:"Items"`
		Calendars []CalendarFolder `xml:"Folders>CalendarFolder"`
	} `xml:"RootFolder"`
	Items struct {
		List []Item `xml:",any"`
	} `xml:"Items"`
	Calendars   []CalendarFolder `xml:"Folders>CalendarFolder"`
	Attachments struct {
		List []Attachment `xml:",any"`
	} `xml:"Attachments"`
	Conversation struct {
		Nodes []struct {
			Items struct {
				List []Item `xml:",any"`
			} `xml:"Items"`
		} `xml:"ConversationNodes>ConversationNode"`
	} `xml:"Conversation"`
}

// request sends a call and returns its response messages.
func (c *Client) request(ctx context.Context, body string, limit int64) ([]message, error) {
	var out struct {
		Body struct {
			Response struct {
				Messages struct {
					List []message `xml:",any"`
				} `xml:"ResponseMessages"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	if err := c.call(ctx, body, limit, &out); err != nil {
		return nil, err
	}
	list := out.Body.Response.Messages.List
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: its answer holds no result", ErrUnreachable)
	}
	return list, nil
}

// one is request for a call that has exactly one result.
func (c *Client) one(ctx context.Context, body string, limit int64) (message, error) {
	list, err := c.request(ctx, body, limit)
	if err != nil {
		return message{}, err
	}
	if list[0].Class == "Error" {
		return message{}, &ResponseError{Code: list[0].Code, Text: list[0].Text}
	}
	return list[0], nil
}

// Find is one window of a folder, newest first.
type Find struct {
	Offset, Limit int
	Since         time.Time
	UnreadOnly    bool
	// Query is a search in Exchange's own index. It cannot be combined with
	// Since and UnreadOnly: the caller filters what comes back.
	Query string
}

// FindItems returns the ids in a window, and the offset to continue from, 0
// at the end.
func (c *Client) FindItems(ctx context.Context, f Folder, o Find) (ids []ItemID, next int, err error) {
	var b strings.Builder
	b.WriteString(`<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>`)
	fmt.Fprintf(&b, `<m:IndexedPageItemView MaxEntriesReturned="%d" Offset="%d" BasePoint="Beginning"/>`, o.Limit, o.Offset)
	if o.Query == "" {
		var tests []string
		if !o.Since.IsZero() {
			tests = append(tests, `<t:IsGreaterThanOrEqualTo><t:FieldURI FieldURI="item:DateTimeReceived"/><t:FieldURIOrConstant><t:Constant Value="`+
				o.Since.UTC().Format(time.RFC3339)+`"/></t:FieldURIOrConstant></t:IsGreaterThanOrEqualTo>`)
		}
		if o.UnreadOnly {
			tests = append(tests, `<t:IsEqualTo><t:FieldURI FieldURI="message:IsRead"/><t:FieldURIOrConstant><t:Constant Value="false"/></t:FieldURIOrConstant></t:IsEqualTo>`)
		}
		switch len(tests) {
		case 1:
			b.WriteString(`<m:Restriction>` + tests[0] + `</m:Restriction>`)
		case 2:
			b.WriteString(`<m:Restriction><t:And>` + tests[0] + tests[1] + `</t:And></m:Restriction>`)
		}
		b.WriteString(`<m:SortOrder><t:FieldOrder Order="Descending"><t:FieldURI FieldURI="item:DateTimeReceived"/></t:FieldOrder></m:SortOrder>`)
	}
	b.WriteString(`<m:ParentFolderIds>` + c.folder(f) + `</m:ParentFolderIds>`)
	if o.Query != "" {
		b.WriteString(`<m:QueryString>` + esc(o.Query) + `</m:QueryString>`)
	}
	b.WriteString(`</m:FindItem>`)
	m, err := c.one(ctx, b.String(), maxAnswer)
	if err != nil {
		return nil, 0, err
	}
	for _, it := range m.Root.Items.List {
		if it.ID.ID != "" {
			ids = append(ids, it.ID)
		}
	}
	if !m.Root.Last && len(ids) > 0 {
		next = o.Offset + len(ids)
	}
	return ids, next, nil
}

// ErrTooMany is a calendar window with more events than one view returns.
var ErrTooMany = errors.New("the window holds more events than can be read at once; ask for a shorter one")

const maxView = 1000

// CalendarView returns the ids of every occurrence in [from, to), a
// recurring event expanded by the server.
func (c *Client) CalendarView(ctx context.Context, f Folder, from, to time.Time) ([]ItemID, error) {
	m, err := c.one(ctx, fmt.Sprintf(`<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>`+
		`<m:CalendarView MaxEntriesReturned="%d" StartDate="%s" EndDate="%s"/><m:ParentFolderIds>%s</m:ParentFolderIds></m:FindItem>`,
		maxView, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339), c.folder(f)), maxAnswer)
	if err != nil {
		return nil, err
	}
	var ids []ItemID
	for _, it := range m.Root.Items.List {
		if it.ID.ID != "" {
			ids = append(ids, it.ID)
		}
	}
	if !m.Root.Last && len(ids) >= maxView {
		return nil, ErrTooMany
	}
	return ids, nil
}

// batch is how many items one GetItem asks for.
const batch = 50

// GetItems reads the named fields of items, in order. Items the server will
// not give are returned apart, so one bad item does not cost the rest.
func (c *Client) GetItems(ctx context.Context, ids []string, fields []string) (items []Item, missing []string, err error) {
	var props strings.Builder
	for _, f := range fields {
		props.WriteString(`<t:FieldURI FieldURI="` + esc(f) + `"/>`)
	}
	for len(ids) > 0 {
		n := min(batch, len(ids))
		var b strings.Builder
		b.WriteString(`<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:BodyType>Text</t:BodyType><t:AdditionalProperties>` +
			props.String() + `</t:AdditionalProperties></m:ItemShape><m:ItemIds>`)
		for _, id := range ids[:n] {
			b.WriteString(`<t:ItemId Id="` + esc(id) + `"/>`)
		}
		b.WriteString(`</m:ItemIds></m:GetItem>`)
		msgs, err := c.request(ctx, b.String(), maxAnswer)
		if errors.Is(err, ErrTooLarge) && n > 1 {
			// One huge body must not hide the others: one at a time.
			for _, id := range ids[:n] {
				got, _, err := c.GetItems(ctx, []string{id}, fields)
				if err != nil && !errors.Is(err, ErrTooLarge) {
					return nil, nil, err
				}
				if len(got) == 0 {
					missing = append(missing, id)
				}
				items = append(items, got...)
			}
			ids = ids[n:]
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		for i, m := range msgs {
			if m.Class == "Error" || len(m.Items.List) == 0 {
				if n == 1 && m.Class == "Error" {
					return nil, nil, &ResponseError{Code: m.Code, Text: m.Text}
				}
				if i < n {
					missing = append(missing, ids[i])
				}
				continue
			}
			items = append(items, m.Items.List[0])
		}
		ids = ids[n:]
	}
	return items, missing, nil
}

// Conversation returns the ids of a conversation's items, oldest first.
func (c *Client) Conversation(ctx context.Context, id string) ([]string, error) {
	m, err := c.one(ctx, `<m:GetConversationItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>`+
		`<m:FoldersToIgnore>`+c.folder(Folder{Name: "deleteditems"})+c.folder(Folder{Name: "drafts"})+`</m:FoldersToIgnore>`+
		`<m:MaxItemsToReturn>100</m:MaxItemsToReturn><m:SortOrder>TreeOrderAscending</m:SortOrder>`+
		`<m:Conversations><t:Conversation><t:ConversationId Id="`+esc(id)+`"/></t:Conversation></m:Conversations></m:GetConversationItems>`, maxAnswer)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range m.Conversation.Nodes {
		for _, it := range n.Items.List {
			if it.ID.ID != "" {
				out = append(out, it.ID.ID)
			}
		}
	}
	return out, nil
}

// GetAttachment reads one attachment: a file's bytes, or the message that
// was attached.
func (c *Client) GetAttachment(ctx context.Context, id string) (Attachment, []byte, error) {
	m, err := c.one(ctx, `<m:GetAttachment><m:AttachmentShape><t:BodyType>Text</t:BodyType></m:AttachmentShape><m:AttachmentIds><t:AttachmentId Id="`+
		esc(id)+`"/></m:AttachmentIds></m:GetAttachment>`, maxAttachmentAnswer)
	if err != nil {
		return Attachment{}, nil, err
	}
	if len(m.Attachments.List) == 0 {
		return Attachment{}, nil, ErrNotFound
	}
	a := m.Attachments.List[0]
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(a.Content), ""))
	if err != nil {
		return Attachment{}, nil, fmt.Errorf("%w: the attachment is not readable", ErrUnreachable)
	}
	a.Content = ""
	if len(raw) > MaxAttachment {
		return Attachment{}, nil, ErrTooLarge
	}
	return a, raw, nil
}

// Calendars lists the mailbox's calendars, the default one first.
func (c *Client) Calendars(ctx context.Context) ([]CalendarFolder, error) {
	const shape = `<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties><t:FieldURI FieldURI="folder:DisplayName"/></t:AdditionalProperties></m:FolderShape>`
	m, err := c.one(ctx, `<m:GetFolder>`+shape+`<m:FolderIds>`+c.folder(Folder{Name: "calendar"})+`</m:FolderIds></m:GetFolder>`, maxAnswer)
	if err != nil {
		return nil, err
	}
	if len(m.Calendars) == 0 {
		return nil, ErrNotFound
	}
	out := m.Calendars[:1]
	// The others are a nicety: a mailbox that will not list them still has
	// its own.
	m, err = c.one(ctx, `<m:FindFolder Traversal="Deep">`+shape+
		`<m:IndexedPageFolderView MaxEntriesReturned="200" Offset="0" BasePoint="Beginning"/>`+
		`<m:Restriction><t:IsEqualTo><t:FieldURI FieldURI="folder:FolderClass"/><t:FieldURIOrConstant><t:Constant Value="IPF.Appointment"/></t:FieldURIOrConstant></t:IsEqualTo></m:Restriction>`+
		`<m:ParentFolderIds>`+c.folder(Folder{Name: "msgfolderroot"})+`</m:ParentFolderIds></m:FindFolder>`, maxAnswer)
	if err != nil {
		return out, nil
	}
	for _, f := range m.Root.Calendars {
		if f.ID.ID != out[0].ID.ID {
			out = append(out, f)
		}
	}
	return out, nil
}
