// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"slices"

	"github.com/Privasys/connectors/files/internal/cloud"
	"github.com/Privasys/connectors/sdk/redact"
)

// What leaves for the agent passes the credential filter here, names and
// paths included. A web link can spell the name out, so it goes when the name
// had something in it; the id still opens the file. Everything here works on
// copies.

func cleanItem(it cloud.Item) cloud.Item {
	if it.Redactions = redact.Fields(&it.Name, &it.Path, &it.ModifiedBy); it.Redactions > 0 {
		it.WebURL = ""
	}
	return it
}

func cleanItems(in []cloud.Item) []cloud.Item {
	out := make([]cloud.Item, len(in))
	for i, it := range in {
		out[i] = cleanItem(it)
	}
	return out
}

func cleanDrives(in []cloud.Drive) []cloud.Drive {
	out := make([]cloud.Drive, len(in))
	for i, d := range in {
		if d.Redactions = redact.Fields(&d.Name, &d.Site); d.Redactions > 0 {
			d.WebURL = ""
		}
		out[i] = d
	}
	return out
}

func cleanChanges(in []cloud.Change) []cloud.Change {
	out := slices.Clone(in)
	for i := range out {
		out[i].Redactions = redact.Fields(&out[i].Name)
	}
	return out
}
