// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ewsdrv

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/connectors/calendar/internal/cal"
	"github.com/Privasys/connectors/sdk/ews/ewstest"
)

type calendar struct {
	ids     string
	last    string
	missing string // a folder that is listed, and not found when opened
}

const meeting = `<t:CalendarItem><t:ItemId Id="e1" ChangeKey="k1"/><t:Subject>Board</t:Subject><t:Body BodyType="Text">Agenda</t:Body>` +
	`<t:Start>2026-10-05T09:00:00Z</t:Start><t:End>2026-10-05T10:00:00Z</t:End><t:IsAllDayEvent>false</t:IsAllDayEvent><t:LegacyFreeBusyStatus>Busy</t:LegacyFreeBusyStatus>` +
	`<t:Location>Room 1</t:Location><t:CalendarItemType>Occurrence</t:CalendarItemType><t:MyResponseType>Accept</t:MyResponseType>` +
	`<t:Organizer><t:Mailbox><t:Name>Bob</t:Name><t:EmailAddress>Bob@corp.example</t:EmailAddress></t:Mailbox></t:Organizer>` +
	`<t:RequiredAttendees><t:Attendee><t:Mailbox><t:EmailAddress>eve@corp.example</t:EmailAddress></t:Mailbox><t:ResponseType>Decline</t:ResponseType></t:Attendee></t:RequiredAttendees>` +
	`<t:Recurrence><t:WeeklyRecurrence><t:Interval>2</t:Interval><t:DaysOfWeek>Monday Thursday</t:DaysOfWeek></t:WeeklyRecurrence><t:EndDateRecurrence><t:EndDate>2026-12-31Z</t:EndDate></t:EndDateRecurrence></t:Recurrence></t:CalendarItem>`

// An all-day event in Auckland, thirteen hours ahead of UTC.
const holiday = `<t:CalendarItem><t:ItemId Id="e2" ChangeKey="k2"/><t:Subject>Holiday</t:Subject><t:Start>2026-10-05T11:00:00Z</t:Start><t:End>2026-10-06T11:00:00Z</t:End>` +
	`<t:StartWallClock>2026-10-06T00:00:00+13:00</t:StartWallClock><t:EndWallClock>2026-10-07T00:00:00+13:00</t:EndWallClock><t:IsAllDayEvent>true</t:IsAllDayEvent><t:LegacyFreeBusyStatus>Free</t:LegacyFreeBusyStatus></t:CalendarItem>`

func (c *calendar) answer(op, req string) string {
	switch op {
	case "GetFolder":
		return ewstest.OK(op, `<m:Folders><t:CalendarFolder><t:FolderId Id="main"/><t:DisplayName>Calendar</t:DisplayName></t:CalendarFolder></m:Folders>`)
	case "FindFolder":
		return ewstest.OK(op, `<m:RootFolder><t:Folders><t:CalendarFolder><t:FolderId Id="main"/><t:DisplayName>Calendar</t:DisplayName></t:CalendarFolder>`+
			`<t:CalendarFolder><t:FolderId Id="team"/><t:DisplayName>Team</t:DisplayName></t:CalendarFolder></t:Folders></m:RootFolder>`)
	case "FindItem":
		if c.missing != "" && strings.Contains(req, `"`+c.missing+`"`) {
			return ewstest.Error(op, "ErrorItemNotFound")
		}
		return ewstest.OK(op, `<m:RootFolder IncludesLastItemInRange="`+c.last+`"><t:Items>`+c.ids+`</t:Items></m:RootFolder>`)
	case "GetItem":
		out := ""
		if strings.Contains(req, `"e1"`) {
			out += ewstest.OK(op, `<m:Items>`+meeting+`</m:Items>`)
		}
		if strings.Contains(req, `"e2"`) {
			out += ewstest.OK(op, `<m:Items>`+holiday+`</m:Items>`)
		}
		return out
	}
	return ""
}

func id(id, key string) string {
	return `<t:CalendarItem><t:ItemId Id="` + id + `" ChangeKey="` + key + `"/></t:CalendarItem>`
}

func open(t *testing.T) (*Driver, *calendar) {
	t.Helper()
	c := &calendar{ids: id("e1", "k1") + id("e2", "k2"), last: "true"}
	d, err := Open(ewstest.New(t, c.answer))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, c
}

func TestCalendarsAndEvents(t *testing.T) {
	d, c := open(t)
	ctx := context.Background()
	cals, err := d.Calendars(ctx)
	if err != nil || len(cals) != 2 || !cals[0].Primary || cals[1].Name != "Team" || !cals[0].ReadOnly {
		t.Fatalf("%+v %v", cals, err)
	}
	from := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	evs, err := d.Events(ctx, "main", from, from.Add(72*time.Hour))
	if err != nil || len(evs) != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	e := evs[0]
	if e.Title != "Board" || e.Host || e.Free || e.Organiser.Address != "bob@corp.example" || e.Attendees[0].Status != "declined" ||
		e.Recurrence != "every 2 weeks on Monday, Thursday, until 2026-12-31" {
		t.Fatalf("%+v", e)
	}
	h := evs[1]
	if !h.AllDay || !h.Free || h.Start.Format("2006-01-02") != "2026-10-06" || h.End.Format("2006-01-02") != "2026-10-07" {
		t.Fatalf("the holiday is on the wrong day: %+v", h)
	}
	if got, err := d.Get(ctx, e.ID); err != nil || got.Title != "Board" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := d.Get(ctx, eventRef{id: "e1", changeKey: "older"}.encode()); !errors.Is(err, cal.ErrStale) {
		t.Fatalf("%v", err)
	}
	if _, err := d.Get(ctx, "nonsense"); !errors.Is(err, cal.ErrBadID) {
		t.Fatalf("%v", err)
	}
	c.last, c.ids = "false", strings.Repeat(id("e1", "k1"), 1000)
	if _, err := d.Events(ctx, "main", from, from.Add(time.Hour)); !errors.Is(err, cal.ErrTooMany) {
		t.Fatalf("a cut-off window must not pass for a whole one: %v", err)
	}
}

func TestChanges(t *testing.T) {
	pollEvery = 5 * time.Millisecond
	d, c := open(t)
	ctx := context.Background()
	got, cur, err := d.Changes(ctx, "", 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	c.ids = id("e1", "k9") + id("e3", "k3")
	got, cur, err = d.Changes(ctx, cur, time.Second)
	if err != nil || len(got) != 3 || got[0].Kind != "changed" || got[2].Kind != "calendar_changed" {
		t.Fatalf("one moved, one new, one gone: %+v %v", got, err)
	}
	if got, _, err = d.Changes(ctx, cur, 20*time.Millisecond); err != nil || len(got) != 0 {
		t.Fatalf("reported twice: %+v %v", got, err)
	}
}

func TestEveryChangeIsRefused(t *testing.T) {
	d, _ := open(t)
	ctx := context.Background()
	_, propose := d.Propose(ctx, "", cal.Proposal{})
	_, update := d.Update(ctx, "", cal.Patch{})
	for _, err := range []error{propose, update, d.Delete(ctx, "")} {
		if !errors.Is(err, cal.ErrReadOnly) {
			t.Errorf("%v", err)
		}
	}
}

func TestACalendarExchangeCannotOpenIsNamed(t *testing.T) {
	d, c := open(t)
	c.missing = "team"
	from := time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)
	evs, err := d.Events(context.Background(), "", from, from.Add(72*time.Hour))
	var p *cal.Partial
	if !errors.As(err, &p) || len(p.Unread) != 1 || p.Unread[0] != "Team" || len(evs) != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	if _, err := d.Events(context.Background(), "team", from, from.Add(time.Hour)); !errors.Is(err, cal.ErrNotFound) {
		t.Fatalf("asked for by name, it is an error: %v", err)
	}
}
