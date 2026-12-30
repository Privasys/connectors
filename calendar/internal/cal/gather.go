// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cal

import (
	"errors"
	"fmt"
	"sort"
)

// Partial comes back WITH the events when some calendars could not be
// opened. It is an error so that a caller that does not know about it fails,
// rather than presenting part of a schedule as all of it.
type Partial struct {
	// Unread names the calendars that were left out.
	Unread []string
}

func (p *Partial) Error() string {
	return fmt.Sprintf("%d of the calendars could not be opened", len(p.Unread))
}

// Gather reads every calendar and returns the events soonest first. An
// account can list a calendar its provider no longer opens, typically one
// that was shared and then withdrawn: that one is left out and named in a
// *Partial. Only "not found" is treated so, and never for the primary
// calendar, without which the answer would mislead.
func Gather(cals []Calendar, read func(Calendar) ([]Event, error)) ([]Event, error) {
	var out []Event
	var unread []string
	for _, c := range cals {
		evs, err := read(c)
		if errors.Is(err, ErrNotFound) && !c.Primary {
			unread = append(unread, c.Name)
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, evs...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	if len(unread) > 0 && len(unread) == len(cals) {
		return nil, fmt.Errorf("%w: none of the calendars could be opened", ErrNotFound)
	}
	if len(unread) > 0 {
		return out, &Partial{Unread: unread}
	}
	return out, nil
}
