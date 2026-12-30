// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package imapdrv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// Said when a mailbox has no such folder, or none that can be told apart. It
// names no folder: the list is the holder's.
var (
	errNoDrafts = errors.New("this mailbox shows no drafts folder that can be recognised, so nothing was stored")
	errNoSent   = errors.New("this mailbox shows no sent folder that can be recognised")
)

// Every IMAP server calls it this (RFC 3501, 5.1), so reading it asks for no
// folder list.
const inbox = "INBOX"

// How long finding the folders may take, a new sign-in included. The mailbox
// is locked meanwhile, and a server that stops answering must not keep it.
var foldersWait = 30 * time.Second

// What the folders are called where a server labels nothing: the names the
// common servers and mail programs create, the usual one first. A name counts
// only at the top of the mailbox or directly under INBOX.
var (
	draftsNames = []string{"Drafts", "Draft", "Brouillons", "Entwürfe", "Borradores", "Bozze", "Rascunhos", "Concepten"}
	sentNames   = []string{"Sent", "Sent Items", "Sent Mail", "Sent Messages",
		"Éléments envoyés", "Envoyés", "Gesendete Elemente", "Gesendet", "Elementos enviados", "Enviados",
		"Posta inviata", "Inviata", "Itens Enviados", "Verzonden items", "Verzonden"}
)

// resolveFolders finds the sent and drafts folders, once they can be listed.
//
// The server's own labels come first (RFC 6154): the names differ per
// provider, per language and per account. A server that announces SPECIAL-USE
// is asked for them. One that does not may still label its folders in a plain
// LIST, as the RFC allows, and refuses the extended command, so it is asked
// the plain way. Only then do the names count. A folder that is not found
// stays empty and its callers refuse: a guessed name fails at the server at
// best, and stores the holder's draft in the wrong place at worst.
//
// It fails when there is no connection and none can be made (selectBox dials
// again by itself, any other use of the connection must stop there), or when
// the folders cannot be listed; the next call then asks again.
func (d *Driver) resolveFolders(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, foldersWait)
	defer cancel()
	fresh := d.cl == nil
	if fresh {
		if err := d.reconnect(ctx); err != nil {
			return err
		}
	}
	if d.folders.known {
		return nil
	}
	err := d.within(ctx, d.findFolders)
	if err != nil && !fresh && ctx.Err() == nil {
		// The connection may have died since the last call: once more on a
		// new one.
		if rerr := d.reconnect(ctx); rerr != nil {
			return fmt.Errorf("%w (reconnect: %v)", err, rerr)
		}
		err = d.within(ctx, d.findFolders)
	}
	return err
}

func (d *Driver) findFolders(cl *imapclient.Client) error {
	var labelled []*imap.ListData
	if cl.Caps().Has(imap.CapSpecialUse) {
		// A refusal is not the end: the plain list below still answers.
		labelled, _ = cl.List("", "*", &imap.ListOptions{SelectSpecialUse: true, ReturnSpecialUse: true}).Collect()
	}
	sent, drafts := labelledAs(labelled, imap.MailboxAttrSent), labelledAs(labelled, imap.MailboxAttrDrafts)
	if sent == "" || drafts == "" {
		all, err := cl.List("", "*", nil).Collect()
		if err != nil {
			return fmt.Errorf("list the folders: %w", err)
		}
		if sent == "" {
			sent = pickFolder(all, imap.MailboxAttrSent, sentNames)
		}
		if drafts == "" {
			drafts = pickFolder(all, imap.MailboxAttrDrafts, draftsNames)
		}
	}
	d.folders.sent, d.folders.drafts, d.folders.known = sent, drafts, true
	return nil
}

// pickFolder is the folder the server labels, else the first known name that
// exists, else "".
func pickFolder(boxes []*imap.ListData, label imap.MailboxAttr, names []string) string {
	if box := labelledAs(boxes, label); box != "" {
		return box
	}
	for _, name := range names {
		for _, b := range boxes {
			if selectable(b) && strings.EqualFold(topName(b), name) {
				return b.Mailbox
			}
		}
	}
	return ""
}

func labelledAs(boxes []*imap.ListData, label imap.MailboxAttr) string {
	for _, b := range boxes {
		if selectable(b) && has(b, label) {
			return b.Mailbox
		}
	}
	return ""
}

func selectable(b *imap.ListData) bool {
	return !has(b, imap.MailboxAttrNoSelect) && !has(b, imap.MailboxAttrNonExistent)
}

func has(b *imap.ListData, label imap.MailboxAttr) bool {
	return slices.ContainsFunc(b.Attrs, func(a imap.MailboxAttr) bool { return strings.EqualFold(string(a), string(label)) })
}

// topName is the folder's name, without the INBOX some servers keep every
// folder under. A folder any deeper keeps its path, and so matches no name.
func topName(b *imap.ListData) string {
	if b.Delim == 0 {
		return b.Mailbox
	}
	if parent, name, ok := strings.Cut(b.Mailbox, string(b.Delim)); ok && strings.EqualFold(parent, "INBOX") {
		return name
	}
	return b.Mailbox
}
