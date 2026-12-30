// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package ewsdrv implements cal.Driver over a company's own Exchange server,
// read-only: every method that would change the calendar refuses, and the
// client beneath (sdk/ews) has no request that could.
package ewsdrv

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/Privasys/connectors/calendar/internal/cal"
	"github.com/Privasys/connectors/sdk/ews"
	"github.com/Privasys/connectors/sdk/feed"
	"github.com/Privasys/connectors/sdk/redact"
)

// Driver is one calendar account.
type Driver struct {
	c   *ews.Client
	now func() time.Time
}

var _ cal.Driver = (*Driver)(nil)

// Open prepares the account; the first call signs in.
func Open(cfg ews.Config) (*Driver, error) {
	c, err := ews.Open(cfg)
	if err != nil {
		return nil, err
	}
	return &Driver{c: c, now: time.Now}, nil
}

func (d *Driver) Close() error { return d.c.Close() }

func known(err error) error {
	switch {
	case errors.Is(err, ews.ErrNotFound):
		return fmt.Errorf("%w: %v", cal.ErrNotFound, err)
	case errors.Is(err, ews.ErrTooMany):
		return cal.ErrTooMany
	}
	return err
}

// ---------------------------------------------------------------- ids

type eventRef struct{ cal, id, changeKey string }

const idVersion = "ews1"

func (r eventRef) encode() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join([]string{idVersion, r.cal, r.id, r.changeKey}, "\x00")))
}

func parseID(s string) (eventRef, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return eventRef{}, fmt.Errorf("%w: %v", cal.ErrBadID, err)
	}
	p := strings.Split(string(raw), "\x00")
	if len(p) != 4 || p[0] != idVersion || p[2] == "" {
		return eventRef{}, cal.ErrBadID
	}
	return eventRef{cal: p[1], id: p[2], changeKey: p[3]}, nil
}

// ---------------------------------------------------------------- reading

var eventFields = []string{"item:Subject", "item:Body", "calendar:Start", "calendar:End", "calendar:StartWallClock", "calendar:EndWallClock",
	"calendar:IsAllDayEvent", "calendar:LegacyFreeBusyStatus", "calendar:Location", "calendar:IsCancelled", "calendar:CalendarItemType",
	"calendar:MyResponseType", "calendar:Organizer", "calendar:RequiredAttendees", "calendar:OptionalAttendees",
	"calendar:Recurrence", "calendar:JoinOnlineMeetingUrl"}

// Calendars lists the holder's calendars, their own first. Every one is
// read-only here.
func (d *Driver) Calendars(ctx context.Context) ([]cal.Calendar, error) {
	folders, err := d.c.Calendars(ctx)
	if err != nil {
		return nil, known(err)
	}
	var out []cal.Calendar
	for i, f := range folders {
		out = append(out, cal.Calendar{ID: f.ID.ID, Name: f.Name, Primary: i == 0, ReadOnly: true})
	}
	return out, nil
}

func (d *Driver) Events(ctx context.Context, calendar string, from, to time.Time) ([]cal.Event, error) {
	if !to.After(from) {
		return nil, errors.New("to must be after from")
	}
	if to.Sub(from) > cal.MaxWindow {
		return nil, fmt.Errorf("the window is longer than %d days", int(cal.MaxWindow.Hours()/24))
	}
	// A calendar named by the caller is never left out.
	cals := []cal.Calendar{{ID: calendar, Primary: true}}
	if calendar == "" {
		var err error
		if cals, err = d.Calendars(ctx); err != nil {
			return nil, err
		}
	}
	return cal.Gather(cals, func(c cal.Calendar) ([]cal.Event, error) {
		return d.view(ctx, c.ID, from, to)
	})
}

// view is one calendar's view of the window.
func (d *Driver) view(ctx context.Context, calendar string, from, to time.Time) ([]cal.Event, error) {
	ids, err := d.c.CalendarView(ctx, ews.Folder{ID: calendar}, from, to)
	if err != nil {
		return nil, known(err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	raw := make([]string, len(ids))
	for i := range ids {
		raw[i] = ids[i].ID
	}
	items, _, err := d.c.GetItems(ctx, raw, eventFields)
	if err != nil {
		return nil, known(err)
	}
	out := make([]cal.Event, 0, len(items))
	for _, it := range items {
		out = append(out, convert(it, calendar, d.c.Mailbox()))
	}
	return out, nil
}

func (d *Driver) Get(ctx context.Context, id string) (cal.Event, error) {
	ref, err := parseID(id)
	if err != nil {
		return cal.Event{}, err
	}
	items, _, err := d.c.GetItems(ctx, []string{ref.id}, eventFields)
	if err != nil {
		return cal.Event{}, known(err)
	}
	if len(items) == 0 {
		return cal.Event{}, cal.ErrNotFound
	}
	if ref.changeKey != "" && items[0].ID.ChangeKey != "" && items[0].ID.ChangeKey != ref.changeKey {
		return cal.Event{}, cal.ErrStale
	}
	return convert(items[0], ref.cal, d.c.Mailbox()), nil
}

// ---------------------------------------------------------------- mapping

func person(m ews.Mailbox) cal.Attendee {
	a := cal.Attendee{Name: m.Name, Address: strings.ToLower(m.Address)}
	if !strings.Contains(a.Address, "@") {
		a.Address = "" // Exchange's own directory name, not an address
	}
	return a
}

func convert(it ews.Item, calendar, self string) cal.Event {
	ev := cal.Event{
		ID:       eventRef{cal: calendar, id: it.ID.ID, changeKey: it.ID.ChangeKey}.encode(),
		Calendar: calendar, Title: strings.TrimSpace(it.Subject), Location: strings.TrimSpace(it.Location),
		Start: ews.ParseTime(it.Start).UTC(), End: ews.ParseTime(it.End).UTC(), AllDay: it.AllDay,
		ConferenceLink: it.JoinURL,
	}
	if it.AllDay {
		ev.Start, ev.End = day(it.StartWallClock, ev.Start), day(it.EndWallClock, ev.End)
		if !ev.End.After(ev.Start) {
			ev.End = ev.Start.Add(24 * time.Hour)
		}
	}
	if text := strings.TrimSpace(it.Body.Text); text != "" {
		r := redact.Part(text, 0, len(text), ev.Title)
		ev.Description, ev.Redactions = r.Text, r.Count
	}
	for _, a := range append(append([]ews.Attendee{}, it.Required...), it.Optional...) {
		p := person(a.Mailbox)
		if p.Address == "" && p.Name == "" {
			continue
		}
		switch a.Response {
		case "Accept", "Organizer":
			p.Status = "accepted"
		case "Decline":
			p.Status = "declined"
		case "Tentative":
			p.Status = "tentative"
		default:
			p.Status = "needs-action"
		}
		ev.Attendees = append(ev.Attendees, p)
	}
	if it.Organizer != nil && (it.Organizer.Address != "" || it.Organizer.Name != "") {
		p := person(*it.Organizer)
		ev.Organiser = &p
	}
	ev.Host = it.MyResponse == "Organizer" || ev.Organiser == nil || strings.EqualFold(ev.Organiser.Address, self)
	switch {
	case it.Cancelled:
		ev.Status = "cancelled"
	case it.Busy == "Tentative":
		ev.Status = "tentative"
	default:
		ev.Status = "confirmed"
	}
	switch it.Busy {
	case "Busy", "Tentative", "OOF":
	default:
		ev.Free = true
	}
	if it.Recurrence != nil {
		ev.Recurrence = recurrence(*it.Recurrence)
	} else if it.CalendarType == "Occurrence" || it.CalendarType == "Exception" {
		ev.Recurrence = "recurring"
	}
	return ev
}

// day is the date an all-day event's edge falls on. Exchange keeps it as
// midnight where the holder is: the wall clock names the date outright. An
// answer without one leaves an instant, whose date is the nearest midnight's.
func day(wall string, instant time.Time) time.Time {
	t := ews.ParseTime(wall)
	if t.IsZero() {
		t = instant.Add(12 * time.Hour)
	}
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// recurrence says the rule as a sentence.
func recurrence(r ews.Recurrence) string {
	s, end := "recurring", ""
	for _, p := range r.Parts {
		every := func(one, many string) string {
			if p.Interval <= 1 {
				return "every " + one
			}
			return fmt.Sprintf("every %d %s", p.Interval, many)
		}
		days := strings.Join(strings.Fields(p.DaysOfWeek), ", ")
		switch p.XMLName.Local {
		case "DailyRecurrence":
			s = every("day", "days")
		case "WeeklyRecurrence":
			s = every("week", "weeks") + " on " + days
		case "AbsoluteMonthlyRecurrence":
			s = fmt.Sprintf("%s on day %d", every("month", "months"), p.DayOfMonth)
		case "RelativeMonthlyRecurrence":
			s = every("month", "months") + " on the " + strings.ToLower(p.WeekIndex) + " " + days
		case "AbsoluteYearlyRecurrence":
			s = fmt.Sprintf("every year on %s %d", p.Month, p.DayOfMonth)
		case "RelativeYearlyRecurrence":
			s = "every year on the " + strings.ToLower(p.WeekIndex) + " " + days + " of " + p.Month
		case "EndDateRecurrence":
			if len(p.EndDate) >= 10 {
				end = ", until " + p.EndDate[:10]
			}
		case "NumberedRecurrence":
			end = fmt.Sprintf(", %d times", p.Count)
		}
	}
	return s + end
}

// ---------------------------------------------------------------- changes

// The feed compares the holder's own calendar with what it was: the cursor
// holds a short hash of each event in a fixed window and of its version.
// The window is set when the cursor is first made and moved on once a week,
// so an event does not count as changed because time passed.
type cursor struct {
	V    int               `json:"v"`
	From int64             `json:"f"`
	Seen map[uint32]uint32 `json:"s"`
}

const (
	cursorTag  = "ews:"
	windowBack = 7 * 24 * time.Hour
	reWindow   = 7 * 24 * time.Hour
)

// pollEvery is how often a held call asks the server. A variable so a test
// can shorten it.
var pollEvery = 30 * time.Second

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
	if err != nil || json.Unmarshal(raw, &c) != nil || c.V != 1 || c.From <= 0 {
		return cursor{}, false
	}
	return c, true
}

func hash(s string) uint32 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	sum := h.Sum(nil)
	return binary.BigEndian.Uint32(sum) ^ binary.BigEndian.Uint32(sum[4:])
}

var primary = ews.Folder{Name: "calendar"}

func (d *Driver) snapshot(ctx context.Context, from time.Time) ([]ews.ItemID, cursor, error) {
	ids, err := d.c.CalendarView(ctx, primary, from, from.Add(windowBack+cal.MaxWindow))
	if err != nil {
		return nil, cursor{}, err
	}
	c := cursor{V: 1, From: from.Unix(), Seen: map[uint32]uint32{}}
	for _, id := range ids {
		c.Seen[hash(id.ID)] = hash(id.ChangeKey)
	}
	return ids, c, nil
}

func (d *Driver) Changes(ctx context.Context, since string, wait time.Duration) ([]cal.Change, string, error) {
	ctx, cancel := d.c.Bind(ctx)
	defer cancel()
	state, ok := decodeCursor(since)
	if !ok {
		_, fresh, err := d.snapshot(ctx, d.now().Add(-windowBack))
		if err != nil {
			return nil, since, known(err)
		}
		state = fresh
		if wait <= 0 {
			return nil, state.encode(), nil
		}
	}
	var changes []cal.Change
	_, err := feed.Poll(ctx, wait, pollEvery, func(ctx context.Context) (bool, error) {
		ids, now, err := d.snapshot(ctx, time.Unix(state.From, 0))
		if err != nil {
			return false, err
		}
		for _, id := range ids {
			if old, had := state.Seen[hash(id.ID)]; !had || old != hash(id.ChangeKey) {
				changes = append(changes, cal.Change{Kind: "changed", ID: eventRef{id: id.ID, changeKey: id.ChangeKey}.encode()})
			}
		}
		for h := range state.Seen {
			if _, still := now.Seen[h]; !still {
				// Only its hash is known, so the agent is told to list again.
				changes = append(changes, cal.Change{Kind: "calendar_changed"})
				break
			}
		}
		state = now
		return len(changes) > 0, nil
	})
	if err != nil {
		return nil, since, known(err)
	}
	if d.now().Sub(time.Unix(state.From, 0)) > windowBack+reWindow {
		if _, fresh, err := d.snapshot(ctx, d.now().Add(-windowBack)); err == nil {
			state = fresh
		}
	}
	return changes, state.encode(), nil
}

// ---------------------------------------------------------------- writing

func (d *Driver) Propose(context.Context, string, cal.Proposal) (cal.Event, error) {
	return cal.Event{}, cal.ErrReadOnly
}
func (d *Driver) Update(context.Context, string, cal.Patch) (cal.Event, error) {
	return cal.Event{}, cal.ErrReadOnly
}
func (d *Driver) Delete(context.Context, string) error { return cal.ErrReadOnly }
