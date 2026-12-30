// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package check

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"
)

// ownerHeader is the runtime's word that this caller is the app's owner or
// an admin, on a route declared for the owner. The runtime removes it from
// anything a client sends.
const ownerHeader = "X-Privasys-Configure-Authorized"

// owner returns the owner's subject, or "". An admin is refused: what is
// asked for here is the owner's own mailbox.
func owner(r *http.Request) string {
	role, sub := "", ""
	for _, part := range strings.Split(r.Header.Get(ownerHeader), ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "role":
			role = v
		case "sub":
			sub = v
		}
	}
	if role != "owner" {
		return ""
	}
	return sub
}

// limit bounds one run. A document may take ninety seconds of its own.
const limit = 4 * time.Minute

// Handler serves connect-<name> and check-<name> for each target. verified
// says the runtime vouches for ownerHeader; without it nobody is the owner.
func Handler(targets []Target, verified bool) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	busy := make(chan struct{}, 1)
	route := func(name string, run func(context.Context, string) []Step) {
		m.HandleFunc("POST /"+name, func(w http.ResponseWriter, r *http.Request) {
			sub := owner(r)
			if !verified || sub == "" {
				answer(w, http.StatusForbidden, map[string]any{"error": "only the owner of this app can run it"})
				return
			}
			select {
			case busy <- struct{}{}:
				defer func() { <-busy }()
			default:
				answer(w, http.StatusConflict, map[string]any{"error": "a check is running already"})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), limit)
			defer cancel()
			steps := run(ctx, sub)
			count := map[string]int{}
			for _, s := range steps {
				count[s.Result]++
			}
			log.Printf("%s: %d passed, %d failed, %d skipped", name, count["passed"], count["failed"], count["skipped"])
			answer(w, http.StatusOK, map[string]any{"steps": steps, "passed": count["passed"], "failed": count["failed"], "skipped": count["skipped"]})
		})
	}
	for i := range targets {
		t := &targets[i]
		route("connect-"+t.Name, t.Connect)
		route("check-"+t.Name, t.Check)
	}
	return m
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
