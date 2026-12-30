// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package check

import (
	"context"
	"errors"
	"unicode/utf8"
)

type message struct {
	ID          string `json:"id"`
	Repliable   bool   `json:"repliable"`
	HasAttach   bool   `json:"has_attachments"`
	Text        string `json:"text"`
	Attachments []struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
		Part string `json:"part"`
	} `json:"attachments"`
}

// opened is how many messages with attachments are opened to find one of
// each kind, among the newest listed.
const (
	listed = 200
	opened = 30
)

// Mail lists, reads, stores one draft and removes it, and reads one
// attachment of each kind.
func Mail(ctx context.Context, c *Caller) []Step {
	var page struct {
		Headers []message `json:"headers"`
	}
	if err := c.call(ctx, "list_messages", map[string]any{"limit": listed}, &page); err != nil {
		return []Step{failed("list messages", err)}
	}
	out := []Step{passed("list messages", "%d listed", len(page.Headers))}
	if len(page.Headers) == 0 {
		return append(out, skipped("everything else", "the inbox is empty"))
	}

	var m message
	if err := c.call(ctx, "get_message", map[string]any{"id": page.Headers[0].ID}, &m); err != nil {
		out = append(out, failed("read a message", err))
	} else {
		out = append(out, passed("read a message", "%d characters", utf8.RuneCountInString(m.Text)))
	}
	out = append(out, draft(ctx, c, page.Headers)...)
	var sent struct {
		Count int `json:"count"`
	}
	if err := c.call(ctx, "list_sent", map[string]any{"limit": 1}, &sent); err != nil {
		out = append(out, failed("list sent mail", err))
	} else {
		out = append(out, passed("list sent mail", "%d read", sent.Count))
	}

	found, tries := map[string]map[string]any{}, 0
	for _, h := range page.Headers {
		if !h.HasAttach || tries == opened || len(found) == len(kinds) {
			continue
		}
		tries++
		var m message
		if c.call(ctx, "get_message", map[string]any{"id": h.ID, "max_bytes": 1024}, &m) != nil {
			continue
		}
		for _, a := range m.Attachments {
			if k := kindOf(a.Name); k != "" && found[k] == nil && a.Size > 0 {
				found[k] = map[string]any{"id": h.ID, "part": a.Part}
			}
		}
	}
	return append(out, readEach(found, func(in map[string]any) (int, string, error) {
		var a struct {
			Text string `json:"text"`
			Note string `json:"note"`
		}
		err := c.call(ctx, "get_attachment", in, &a)
		return utf8.RuneCountInString(a.Text), a.Note, err
	})...)
}

func draft(ctx context.Context, c *Caller, headers []message) []Step {
	to := ""
	for _, h := range headers {
		if h.Repliable {
			to = h.ID
			break
		}
	}
	if to == "" {
		return []Step{skipped("store a draft", "no message here can be replied to")}
	}
	var d struct {
		Draft struct {
			ID string `json:"id"`
		} `json:"draft"`
	}
	if err := c.call(ctx, "create_draft", map[string]any{"reply_to": to, "body": "A test draft. It is safe to delete."}, &d); err != nil {
		return []Step{failed("store a draft", err)}
	}
	out := []Step{passed("store a draft", "stored, not sent")}
	if d.Draft.ID == "" {
		return append(out, failed("remove the draft", errors.New("the server gave it no id; please delete the test draft by hand")))
	}
	if err := c.call(ctx, "delete_draft", map[string]any{"id": d.Draft.ID}, nil); err != nil {
		return append(out, failed("remove the draft", errors.New("please delete the test draft by hand: "+err.Error())))
	}
	return append(out, passed("remove the draft", "removed"))
}

// Calendar lists the calendars and the coming week. It changes nothing.
func Calendar(ctx context.Context, c *Caller) []Step {
	var cals struct {
		Calendars []struct{} `json:"calendars"`
	}
	if err := c.call(ctx, "list_calendars", nil, &cals); err != nil {
		return []Step{failed("list calendars", err)}
	}
	out := []Step{passed("list calendars", "%d found", len(cals.Calendars))}
	var evs struct {
		Events []struct{} `json:"events"`
		Unread []struct{} `json:"unread_calendars"`
	}
	if err := c.call(ctx, "list_events", nil, &evs); err != nil {
		return append(out, failed("list the coming week", err))
	}
	return append(out, passed("list the coming week", "%d events, %d calendars the provider could not open", len(evs.Events), len(evs.Unread)))
}

// Files lists the drives and the top of the first one, and reads one file of
// each kind found there or one folder down. It changes nothing.
func Files(ctx context.Context, c *Caller) []Step {
	var drives struct {
		Drives []struct {
			ID string `json:"id"`
		} `json:"drives"`
	}
	if err := c.call(ctx, "list_drives", nil, &drives); err != nil {
		return []Step{failed("list drives", err)}
	}
	out := []Step{passed("list drives", "%d found", len(drives.Drives))}
	if len(drives.Drives) == 0 {
		return append(out, skipped("everything else", "there is no drive"))
	}
	type item struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Folder bool   `json:"folder"`
		Size   int64  `json:"size"`
	}
	list := func(folder string) ([]item, error) {
		in := map[string]any{"drive": drives.Drives[0].ID, "limit": 200}
		if folder != "" {
			in["path_or_id"] = folder
		}
		var got struct {
			Items []item `json:"items"`
		}
		err := c.call(ctx, "list_folder", in, &got)
		return got.Items, err
	}
	top, err := list("")
	if err != nil {
		return append(out, failed("list a folder", err))
	}
	out = append(out, passed("list a folder", "%d items", len(top)))

	found := map[string]map[string]any{}
	pick := func(items []item) {
		for _, i := range items {
			if k := kindOf(i.Name); k != "" && !i.Folder && i.Size > 0 && found[k] == nil {
				found[k] = map[string]any{"id": i.ID}
			}
		}
	}
	pick(top)
	tries := 0
	for _, i := range top {
		if !i.Folder || tries == opened || len(found) == len(kinds) {
			continue
		}
		tries++
		if below, err := list(i.ID); err == nil {
			pick(below)
		}
	}
	return append(out, readEach(found, func(in map[string]any) (int, string, error) {
		var f struct {
			Text string `json:"text"`
			Note string `json:"note"`
		}
		err := c.call(ctx, "get_file", in, &f)
		return utf8.RuneCountInString(f.Text), f.Note, err
	})...)
}
