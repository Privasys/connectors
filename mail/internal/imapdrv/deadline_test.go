// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package imapdrv

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/connectors/sdk/dial"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

// silent is a connection to a server that stops answering at one command:
// the command is taken and never arrives.
type silent struct {
	net.Conn
	at func() string
}

func (s silent) Write(b []byte) (int, error) {
	if at := s.at(); at != "" && bytes.Contains(b, []byte(at)) {
		return len(b), nil
	}
	return s.Conn.Write(b)
}

const withFile = "Subject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n" +
	"--b\r\nContent-Type: text/csv; name=q.csv\r\nContent-Disposition: attachment; filename=q.csv\r\n\r\na,b\r\n--b--\r\n"

func mailboxThatStops(t *testing.T) (*Driver, func(string)) {
	t.Helper()
	mem := imapmemserver.New()
	user := imapmemserver.NewUser("ada", "pw")
	if err := user.Create("INBOX", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := user.Append("INBOX", literal{strings.NewReader(withFile)}, &imap.AppendOptions{}); err != nil {
		t.Fatal(err)
	}
	mem.AddUser(user)
	srv := imapserver.New(&imapserver.Options{InsecureAuth: true,
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return mem.NewSession(), nil, nil
		}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var mu sync.Mutex
	stopAt := ""
	prev := dialTLS
	dialTLS = func(ctx context.Context, _ string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		return silent{c, func() string { mu.Lock(); defer mu.Unlock(); return stopAt }}, err
	}
	t.Cleanup(func() { dialTLS = prev })
	d, err := Open(Config{Host: "mail.example.org:993", User: "ada", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	return d, func(at string) { mu.Lock(); defer mu.Unlock(); stopAt = at }
}

type literal struct{ *strings.Reader }

func (l literal) Size() int64 { return l.Reader.Size() }

// Reading an attachment holds what everyone shares, so it ends with its
// deadline at every step, and the mailbox works again once the server does.
func TestAttachmentEndsWithItsDeadlineWhenTheServerGoesSilent(t *testing.T) {
	d, stopAt := mailboxThatStops(t)
	id := encodeID(msgID{Folder: "INBOX", UIDValidity: 1, UID: 1})
	read := func(wait time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		start := time.Now()
		a, err := d.Attachment(ctx, id, "2")
		if took := time.Since(start); took > wait+2*time.Second {
			t.Errorf("it ended after %v, not %v", took, wait)
		}
		if err == nil && strings.TrimSpace(string(a.Data)) != "a,b" {
			t.Errorf("%+v", a)
		}
		return err
	}
	if err := read(10 * time.Second); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"EXAMINE", "BODYSTRUCTURE", "BODY.PEEK[2]"} {
		stopAt(at)
		if err := read(200 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("silent at %s: %v", at, err)
		}
		stopAt("")
		if err := read(10 * time.Second); err != nil {
			t.Errorf("after the silence at %s: %v", at, err)
		}
	}

	// The connection dropped, and a server that will not finish the new
	// sign-in either.
	_ = d.cl.Close()
	stopAt("LOGIN")
	if err := read(200 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("silent at the sign-in: %v", err)
	}
	stopAt("")
	if err := read(10 * time.Second); err != nil {
		t.Errorf("after the sign-in failed: %v", err)
	}

	// Another call has the mailbox.
	d.mu.Lock()
	if err := read(200 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting for the mailbox: %v", err)
	}
	d.mu.Unlock()
}

// A draft for a server that can no longer be reached is refused: there is no
// connection to store it on.
func TestADraftWithNoConnectionIsRefused(t *testing.T) {
	d, _ := mailboxThatStops(t)
	dialTLS = func(context.Context, string) (net.Conn, error) { return nil, errors.New("no route") }
	if err := d.Close(); err != nil {
		t.Log(err)
	}
	if err := d.resolveFolders(context.Background()); !errors.Is(err, ErrUnreachable) {
		t.Errorf("no connection: %v", err)
	}
	if d.cl != nil {
		t.Error("a connection was kept")
	}
}

func TestAServerInsideIsNotDialled(t *testing.T) {
	for _, host := range []string{"127.0.0.1:993", "localhost:993", "169.254.169.254:443", "10.0.0.1:993", "8.8.8.8:22"} {
		_, err := Open(Config{Host: host, User: "ada", Password: "pw"})
		if !errors.Is(err, dial.ErrBlocked) || !errors.Is(err, ErrUnreachable) {
			t.Errorf("%s: %v", host, err)
		}
	}
}
