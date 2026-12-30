// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"slices"

	"github.com/Privasys/connectors/mail/internal/mail"
	"github.com/Privasys/connectors/sdk/redact"
)

// What leaves for the agent passes the credential filter here, titles and
// names included. The driver's own data stays as the mailbox holds it: a
// reply is built from the real subject. So everything here works on copies.

func cleanHeader(h mail.Header) mail.Header {
	h.To, h.Cc = slices.Clone(h.To), slices.Clone(h.Cc)
	n := redact.Fields(&h.Subject, &h.Snippet, &h.From.Name)
	for _, list := range [][]mail.Address{h.To, h.Cc} {
		for i := range list {
			n += redact.Fields(&list[i].Name)
		}
	}
	h.Redactions += n
	return h
}

func cleanPage(p mail.Page) mail.Page {
	p.Headers = slices.Clone(p.Headers)
	for i := range p.Headers {
		p.Headers[i] = cleanHeader(p.Headers[i])
	}
	return p
}

// cleanMessage reports one number for the whole message: what the driver
// removed from the body, and what is removed here.
func cleanMessage(m mail.Message) mail.Message {
	m.Header = cleanHeader(m.Header)
	m.Redactions += m.Header.Redactions
	m.Header.Redactions = 0
	m.Attachments = slices.Clone(m.Attachments)
	for i := range m.Attachments {
		m.Redactions += redact.Fields(&m.Attachments[i].Name)
	}
	return m
}

func cleanMessages(in []mail.Message) []mail.Message {
	out := slices.Clone(in)
	for i := range out {
		out[i] = cleanMessage(out[i])
	}
	return out
}
