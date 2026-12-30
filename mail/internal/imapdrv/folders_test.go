// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package imapdrv

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/connectors/mail/internal/mail"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

// listing answers LIST in one of two ways. A server that announces SPECIAL-USE
// gives its labels when asked for them, and only then. One that does not
// refuses that command, and may still label its folders in the plain answer.
type listing struct {
	imapserver.Session
	labels    map[string]imap.MailboxAttr
	announces bool
	refuse    *atomic.Bool
	refused   *atomic.Int32
	lists     *atomic.Int32
}

func (s listing) List(w *imapserver.ListWriter, ref string, patterns []string, o *imap.ListOptions) error {
	s.lists.Add(1)
	asked := o != nil && (o.SelectSpecialUse || o.ReturnSpecialUse)
	if s.refuse.Load() || asked && !s.announces {
		s.refused.Add(1)
		return &imap.Error{Type: imap.StatusResponseTypeBad, Text: "Command Argument Error. 11"}
	}
	for name, label := range s.labels {
		if asked && label == "" {
			continue
		}
		data := &imap.ListData{Mailbox: name, Delim: '/'}
		if label != "" && asked == s.announces {
			data.Attrs = []imap.MailboxAttr{label}
		}
		if err := w.WriteList(data); err != nil {
			return err
		}
	}
	return nil
}

const question = "From: Grace <grace@example.org>\r\nTo: ada@example.org\r\nSubject: Lunch\r\nMessage-ID: <1@example.org>\r\n" +
	"Date: Wed, 30 Dec 2026 10:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nShall we?\r\n"

type folderServer struct {
	driver  *Driver
	user    *imapmemserver.User
	refuse  atomic.Bool
	refused atomic.Int32
	silent  atomic.Bool
	lists   atomic.Int32
}

// mailboxWith serves INBOX and the given folders, each with one message.
func mailboxWith(t *testing.T, folders map[string]imap.MailboxAttr, announces bool) *folderServer {
	t.Helper()
	fs := &folderServer{user: imapmemserver.NewUser("ada", "pw")}
	mem := imapmemserver.New()
	labels := map[string]imap.MailboxAttr{"INBOX": ""}
	if err := fs.user.Create("INBOX", nil); err != nil {
		t.Fatal(err)
	}
	for name, label := range folders {
		labels[name] = label
		if err := fs.user.Create(name, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := fs.user.Append(name, literal{strings.NewReader(question)}, &imap.AppendOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fs.user.Append("INBOX", literal{strings.NewReader(question)}, &imap.AppendOptions{}); err != nil {
		t.Fatal(err)
	}
	mem.AddUser(fs.user)
	caps := imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}}
	if announces {
		caps[imap.CapSpecialUse], caps[imap.CapListExtended] = struct{}{}, struct{}{}
	}
	srv := imapserver.New(&imapserver.Options{InsecureAuth: true, Caps: caps,
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return listing{mem.NewSession(), labels, announces, &fs.refuse, &fs.refused, &fs.lists}, nil, nil
		}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	prev := dialTLS
	dialTLS = func(ctx context.Context, _ string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		return silent{c, func() string {
			if fs.silent.Load() {
				return "LIST"
			}
			return ""
		}}, err
	}
	t.Cleanup(func() { dialTLS = prev })
	if fs.driver, err = Open(Config{Host: "mail.example.org:993", User: "ada", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	return fs
}

func (fs *folderServer) count(t *testing.T, folder string) uint32 {
	t.Helper()
	st, err := fs.user.Status(folder, &imap.StatusOptions{NumMessages: true})
	if err != nil {
		t.Fatal(err)
	}
	return *st.NumMessages
}

// A draft is stored in the drafts folder of that mailbox and removed from it,
// and sent mail is read, whether the server announces its labels, only shows
// them, or has none.
func TestDraftsAndSentAreFoundOnEveryServer(t *testing.T) {
	inbox := encodeID(msgID{Folder: "INBOX", UIDValidity: 1, UID: 1})
	for name, c := range map[string]struct {
		folders      map[string]imap.MailboxAttr
		announces    bool
		drafts, sent string
	}{
		"announced labels": {map[string]imap.MailboxAttr{"[Gmail]/Brouillons": imap.MailboxAttrDrafts, "[Gmail]/Messages envoyés": imap.MailboxAttrSent}, true,
			"[Gmail]/Brouillons", "[Gmail]/Messages envoyés"},
		"labels in the plain list": {map[string]imap.MailboxAttr{"Utkast": imap.MailboxAttrDrafts, "Skickat": imap.MailboxAttrSent, "Drafts": "", "Sent": ""}, false,
			"Utkast", "Skickat"},
		"names only":          {map[string]imap.MailboxAttr{"Drafts": "", "Sent Items": "", "Archive/Sent": ""}, false, "Drafts", "Sent Items"},
		"names, in French":    {map[string]imap.MailboxAttr{"Brouillons": "", "Éléments envoyés": ""}, false, "Brouillons", "Éléments envoyés"},
		"names under INBOX":   {map[string]imap.MailboxAttr{"INBOX/Drafts": "", "INBOX/Sent": ""}, false, "INBOX/Drafts", "INBOX/Sent"},
		"announced, but none": {map[string]imap.MailboxAttr{"Drafts": "", "Sent": ""}, true, "Drafts", "Sent"},
	} {
		t.Run(name, func(t *testing.T) {
			fs := mailboxWith(t, c.folders, c.announces)
			ref, err := fs.driver.CreateDraft(context.Background(), mail.Draft{ReplyTo: inbox, Body: "Yes."})
			if err != nil {
				t.Fatal(err)
			}
			for folder := range c.folders {
				want := uint32(1)
				if folder == c.drafts {
					want = 2
				}
				if got := fs.count(t, folder); got != want {
					t.Errorf("after the draft, %s holds %d", folder, got)
				}
			}
			if err := fs.driver.DeleteDraft(context.Background(), ref.ID); err != nil {
				t.Fatal(err)
			}
			if got := fs.count(t, c.drafts); got != 1 {
				t.Errorf("after the removal, %s holds %d", c.drafts, got)
			}
			if _, err := fs.driver.Sent(context.Background(), 5, time.Time{}); err != nil || fs.driver.folders.sent != c.sent {
				t.Errorf("sent mail: %v, from %q", err, fs.driver.folders.sent)
			}
			if fs.refused.Load() != 0 {
				t.Errorf("a server that announces no labels was asked for them %d times", fs.refused.Load())
			}
		})
	}
}

// With no such folder, nothing is stored anywhere, nothing is removed, and
// the caller is told.
func TestNoFolderIsGuessed(t *testing.T) {
	folders := map[string]imap.MailboxAttr{"Work/Drafts": "", "Drafts of 2025": "", "Archive": ""}
	fs := mailboxWith(t, folders, false)
	inbox := encodeID(msgID{Folder: "INBOX", UIDValidity: 1, UID: 1})
	if _, err := fs.driver.CreateDraft(context.Background(), mail.Draft{ReplyTo: inbox, Body: "Yes."}); !errors.Is(err, errNoDrafts) {
		t.Errorf("a draft with nowhere to go: %v", err)
	}
	if _, err := fs.driver.Sent(context.Background(), 5, time.Time{}); !errors.Is(err, errNoSent) {
		t.Errorf("sent mail with no such folder: %v", err)
	}
	for _, folder := range []string{"", "INBOX", "Work/Drafts"} {
		if err := fs.driver.DeleteDraft(context.Background(), encodeID(msgID{Folder: folder, UIDValidity: 1, UID: 1})); err == nil {
			t.Errorf("a message in %q was removed as a draft", folder)
		}
	}
	folders["INBOX"] = ""
	for folder := range folders {
		if got := fs.count(t, folder); got != 1 {
			t.Errorf("%s holds %d", folder, got)
		}
	}
	if _, err := fs.driver.List(context.Background(), mail.ListOptions{}); err != nil {
		t.Errorf("the inbox still reads: %v", err)
	}
}

// A list that fails is asked again at the next call, on a connection that
// works, and is never remembered as "no folder".
func TestAFailedListIsAskedAgain(t *testing.T) {
	fs := mailboxWith(t, map[string]imap.MailboxAttr{"Drafts": "", "Sent": ""}, false)
	inbox := encodeID(msgID{Folder: "INBOX", UIDValidity: 1, UID: 1})
	draft := mail.Draft{ReplyTo: inbox, Body: "Yes."}
	fs.refuse.Store(true)
	if _, err := fs.driver.CreateDraft(context.Background(), draft); err == nil || errors.Is(err, errNoDrafts) {
		t.Errorf("a list that failed: %v", err)
	}
	fs.refuse.Store(false)
	_ = fs.driver.cl.Close()
	if _, err := fs.driver.Sent(context.Background(), 5, time.Time{}); err != nil {
		t.Errorf("sent mail after the connection dropped: %v", err)
	}
	if _, err := fs.driver.CreateDraft(context.Background(), draft); err != nil {
		t.Errorf("a draft once the server answers: %v", err)
	}
}

// Reading the inbox needs no folder list, so a server whose list always fails
// is never asked for it.
func TestTheInboxIsReadWithoutAFolderList(t *testing.T) {
	fs := mailboxWith(t, nil, false)
	fs.refuse.Store(true)
	if page, err := fs.driver.List(context.Background(), mail.ListOptions{}); err != nil || len(page.Headers) != 1 {
		t.Errorf("list: %v, %+v", err, page)
	}
	if page, err := fs.driver.Search(context.Background(), "Lunch", mail.ListOptions{}); err != nil || len(page.Headers) != 1 {
		t.Errorf("search: %v, %+v", err, page)
	}
	if _, _, err := fs.driver.Changes(context.Background(), "", 0); err != nil {
		t.Errorf("changes: %v", err)
	}
	if n := fs.lists.Load(); n != 0 {
		t.Errorf("the folders were listed %d times", n)
	}
}

// A server that goes silent at the list gives the mailbox back in time, and
// the mailbox works again once it answers.
func TestASilentFolderListEnds(t *testing.T) {
	prev := foldersWait
	foldersWait = 200 * time.Millisecond
	t.Cleanup(func() { foldersWait = prev })
	fs := mailboxWith(t, map[string]imap.MailboxAttr{"Drafts": "", "Sent": ""}, false)
	fs.silent.Store(true)
	start := time.Now()
	if _, err := fs.driver.Sent(context.Background(), 5, time.Time{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a silent server: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("it took %v", took)
	}
	fs.silent.Store(false)
	foldersWait = prev
	if _, err := fs.driver.Sent(context.Background(), 5, time.Time{}); err != nil {
		t.Errorf("once it answers again: %v", err)
	}
}
