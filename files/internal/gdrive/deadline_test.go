// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package gdrive

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/connectors/files/internal/cloud"
)

// Fetching a file holds what everyone shares, so it ends with its deadline
// whichever answer the provider never gives, or never finishes.
func TestFetchEndsWithItsDeadline(t *testing.T) {
	g := newFakeDrive(t)
	var count, stopAt atomic.Int32
	var inBody atomic.Bool
	inner := g.srv.Config.Handler
	g.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n := count.Add(1); stopAt.Load() != 0 && n >= stopAt.Load() {
			if inBody.Load() {
				_, _ = w.Write([]byte("{"))
				w.(http.Flusher).Flush()
			}
			<-r.Context().Done()
			return
		}
		inner.ServeHTTP(w, r)
	})
	d := open(t, g, "good")
	id := ""
	for folders := []string{""}; id == "" && len(folders) > 0; folders = folders[1:] {
		items, _, err := d.List(context.Background(), "", folders[0], 50, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if it.Folder {
				folders = append(folders, it.ID)
			} else if c, err := d.Fetch(context.Background(), it.ID, cloud.MaxDownload); err == nil && len(c.Data) > 0 {
				id = it.ID
				break
			}
		}
	}
	if id == "" {
		t.Fatal("no file to fetch")
	}
	count.Store(0)
	if _, err := d.Fetch(context.Background(), id, cloud.MaxDownload); err != nil {
		t.Fatal(err)
	}
	requests := count.Load()
	if requests < 2 {
		t.Fatalf("%d requests", requests)
	}
	for _, body := range []bool{false, true} {
		for at := int32(1); at <= requests; at++ {
			count.Store(0)
			inBody.Store(body)
			stopAt.Store(at)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			start := time.Now()
			_, err := d.Fetch(ctx, id, cloud.MaxDownload)
			cancel()
			if took := time.Since(start); err == nil || took > 2*time.Second {
				t.Errorf("silent at request %d, in the body %v: %v after %v", at, body, err, took)
			}
			stopAt.Store(0)
		}
	}
}
