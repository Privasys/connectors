// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package check uses a connector the way an agent does, and says whether it
// worked: it asks the owner's phone for access, then calls the tools under
// that approval. What it answers is counts and verdicts. Nothing a tool
// returned is in it: no name, no subject, no text.
package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/Privasys/connectors/sdk/broker"
)

// Approvals is the runtime's broker, for one declared resource.
type Approvals interface {
	Ask(ctx context.Context, subject string, retry bool) (broker.Ask, error)
	Status(ctx context.Context, subject string) (broker.Status, error)
}

// Target is one connector.
type Target struct {
	Name     string // the resource in privasys.json
	Host     string
	AppID    string
	Approval Approvals
	HTTP     *http.Client
	Steps    func(ctx context.Context, c *Caller) []Step
}

// Targets are the connectors on the test platform. They are written here and
// not configured, so that this app has no way to reach any other.
func Targets() []Target {
	return []Target{
		{Name: "mail", Host: "mail-connector.apps.test.privasys.org", AppID: "7958ba28a8d440f1873a925c15b87aa8", Steps: Mail},
		{Name: "calendar", Host: "calendar-connector.apps.test.privasys.org", AppID: "07a002a2a1364746b5a5b540b604d6ee", Steps: Calendar},
		{Name: "files", Host: "files-connector.apps.test.privasys.org", AppID: "91abe6f12fc9452784ac4987aa0ac65c", Steps: Files},
	}
}

// Step is one thing tried.
type Step struct {
	Step   string `json:"step"`
	Result string `json:"result"` // passed, failed or skipped
	Detail string `json:"detail,omitempty"`
}

func passed(step, format string, a ...any) Step {
	return Step{step, "passed", fmt.Sprintf(format, a...)}
}
func skipped(step, detail string) Step   { return Step{step, "skipped", detail} }
func failed(step string, err error) Step { return Step{step, "failed", err.Error()} }

// Caller calls one connector's tools under one approval.
type Caller struct {
	host  string
	grant string
	http  *http.Client
}

// refusal is a connector's answer other than 200. Its message is the
// connector's own, and may name the account: it goes to the owner, never to
// the log.
type refusal struct {
	status  int
	message string
}

func (e *refusal) Error() string {
	return fmt.Sprintf("the connector answered %d: %s", e.status, e.message)
}

func (c *Caller) call(ctx context.Context, tool string, in map[string]any, out any) error {
	if in == nil {
		in = map[string]any{}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.host+"/tools/"+tool, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Privasys-Grant", c.grant)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if len(e.Error) > 500 {
			e.Error = e.Error[:500]
		}
		return &refusal{res.StatusCode, e.Error}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("the connector's answer could not be read")
	}
	return nil
}

// Connect puts the request to the owner's phone. Running it is their
// gesture, so it asks again whatever was answered before.
func (t *Target) Connect(ctx context.Context, sub string) []Step {
	ask, err := t.Approval.Ask(ctx, sub, true)
	switch {
	case err != nil:
		return []Step{failed("ask the phone", err)}
	case !ask.Pending():
		return []Step{failed("ask the phone", fmt.Errorf("the platform sent nothing (%s)", ask.Status))}
	}
	return []Step{passed("ask the phone", "sent; if nothing arrives, enter host %s and code %s in the wallet", ask.AppHost, ask.Nonce)}
}

// Check runs the steps under the approval the phone gave.
func (t *Target) Check(ctx context.Context, sub string) []Step {
	st, err := t.Approval.Status(ctx, sub)
	switch {
	case err != nil:
		return []Step{failed("approval", err)}
	case st.Declined:
		return []Step{failed("approval", errors.New("it was declined on the phone"))}
	case !st.Approved:
		return []Step{failed("approval", errors.New("not approved yet; run connect-"+t.Name+" first"))}
	}
	grant := st.ServiceResult["grant_id"]
	if grant == "" {
		grant = st.CapabilityID
	}
	if grant == "" {
		return []Step{failed("approval", errors.New("the approval carries no id"))}
	}
	c := &Caller{host: t.Host, grant: grant, http: t.HTTP}
	return append([]Step{passed("approval", "given for: %s", strings.Join(st.Permissions, ", "))}, t.Steps(ctx, c)...)
}

// kinds are the documents a connector reads, by file name.
var kinds = []string{"pdf", "docx", "xlsx", "pptx", "html", "csv", "txt"}

func kindOf(name string) string {
	ext := strings.TrimPrefix(strings.ToLower(path.Ext(name)), ".")
	if ext == "htm" {
		ext = "html"
	}
	for _, k := range kinds {
		if k == ext {
			return k
		}
	}
	return ""
}

// readEach reads one document of each kind found and says how it went. A
// kind that is not there is said to be skipped, never passed.
func readEach(found map[string]map[string]any, read func(in map[string]any) (int, string, error)) []Step {
	var out []Step
	for _, k := range kinds {
		in, ok := found[k]
		if !ok {
			out = append(out, skipped("read a "+k, "none found"))
			continue
		}
		n, note, err := read(in)
		switch {
		case err != nil:
			out = append(out, failed("read a "+k, err))
		case n == 0:
			out = append(out, failed("read a "+k, errors.New("no text came back: "+note)))
		default:
			out = append(out, passed("read a "+k, "%d characters", n))
		}
	}
	return out
}
