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

	"github.com/Privasys/connectors/files/internal/cloud"
)

type titled struct{ *fakeDriver }

// texted is one plain file.
type texted struct {
	*fakeDriver
	text string
}

func (x *texted) Fetch(context.Context, string, int64) (cloud.Content, error) {
	return cloud.Content{Item: cloud.Item{ID: "id-1", Name: "notes.txt"}, MIME: "text/plain", Data: []byte(x.text)}, nil
}

var coded = cloud.Item{ID: "id-1", Name: "Acme code 482913.txt", Path: "/Acme code 482913", ModifiedBy: "Acme code 482913",
	MIME: "text/plain", WebURL: "https://drive.example/Acme%20code%20482913.txt", Drive: "d1"}

func (t *titled) Drives(context.Context) ([]cloud.Drive, error) {
	return []cloud.Drive{{ID: "d1", Name: "Acme code 482913", Site: "Acme code 482913", WebURL: "https://x.example/482913"}}, nil
}
func (t *titled) List(context.Context, string, string, int, string) ([]cloud.Item, string, error) {
	return []cloud.Item{coded, {ID: "id-2", Name: "plain.txt", WebURL: "https://drive.example/plain.txt"}}, "", nil
}
func (t *titled) Search(context.Context, string, string, int) ([]cloud.Item, error) {
	return []cloud.Item{coded}, nil
}
func (t *titled) Fetch(_ context.Context, id string, _ int64) (cloud.Content, error) {
	if id == "big" {
		return cloud.Content{Item: coded}, cloud.ErrTooLarge
	}
	return cloud.Content{Item: coded, MIME: "text/plain", Data: []byte("Your code is 482913")}, nil
}
func (t *titled) Changes(context.Context, string, time.Duration) ([]cloud.Change, string, error) {
	return []cloud.Change{{ID: "id-1", Kind: "changed", Name: coded.Name}}, "cur-1", nil
}

func TestNamesPassTheFilterInEveryTool(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "u1")
	r.call(t, "u1", "list_drives", `{}`) // opens the driver
	r.s.mu.Lock()
	for _, c := range r.s.conns {
		c.drv = &titled{c.drv.(*fakeDriver)}
	}
	r.s.mu.Unlock()
	for _, c := range []struct{ tool, body, want string }{
		{"list_drives", `{}`, `"redactions":2`},
		{"list_folder", `{}`, `"redactions":3`},
		{"search", `{"query":"x"}`, `"redactions":3`},
		{"get_file", `{"id":"id-1"}`, `"redactions":4`},
		{"get_file", `{"id":"big"}`, `"redactions":3`},
		{"changes", `{}`, `"redactions":1`},
	} {
		w := r.call(t, "u1", c.tool, c.body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.tool, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "482913") || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: want %s: %s", c.tool, c.want, w.Body)
		}
		if c.tool == "list_folder" && !strings.Contains(w.Body.String(), "https://drive.example/plain.txt") {
			t.Errorf("an ordinary file keeps its link: %s", w.Body)
		}
	}
	if coded.Name != "Acme code 482913.txt" {
		t.Error("the driver's data changed")
	}
}

// The caller chooses where a page starts, and gets no part of a code by it,
// at a page's end either.
func TestNoOffsetSeparatesACodeFromItsLabel(t *testing.T) {
	r := newRig(t, true)
	r.connect(t, "u1")
	r.call(t, "u1", "list_drives", `{}`)
	code := "Your code is 482 913 for today. "
	drv := &texted{text: strings.Repeat("a", cloud.Page-20) + ". " + code + strings.Repeat("b", 300)}
	r.s.mu.Lock()
	for _, c := range r.s.conns {
		drv.fakeDriver = c.drv.(*fakeDriver)
		c.drv = drv
	}
	r.s.mu.Unlock()
	type page struct {
		Text       string `json:"text"`
		Redactions int    `json:"redactions"`
		Next       int    `json:"next_offset"`
		Size       int    `json:"text_bytes"`
	}
	read := func(offset int) page {
		w := r.call(t, "u1", "get_file", fmt.Sprintf(`{"id":"id-1","offset":%d}`, offset))
		var p page
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%d: %d %s", offset, w.Code, w.Body)
		}
		if strings.Contains(p.Text, "48") || strings.Contains(p.Text, "91") {
			t.Fatalf("offset %d: %q", offset, p.Text[max(0, len(p.Text)-60):])
		}
		return p
	}
	// A page that ends anywhere around the code, and one that starts there.
	for i := range len(code) + 4 {
		read(cloud.Page - 20 + i)
		if i%3 == 0 { // a whole page each
			read(i)
		}
	}
	// Page by page, nothing is lost and the places are the file's own.
	first := read(0)
	if first.Next != cloud.Page || first.Size != len(drv.text) {
		t.Errorf("next %d, size %d", first.Next, first.Size)
	}
	if last := read(first.Next); last.Next != 0 || !strings.HasSuffix(last.Text, strings.Repeat("b", 300)) {
		t.Errorf("%+v", last)
	}
}
