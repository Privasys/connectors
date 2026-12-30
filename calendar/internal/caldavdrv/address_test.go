// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package caldavdrv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Privasys/connectors/sdk/dial"
)

// A calendar server names the addresses to go on with. Each is held to the
// same rule as the first: https, on the public internet.
func TestTheServersOwnAddressesAreHeldToTheRule(t *testing.T) {
	var inside, others atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inside.Add(1) }))
	defer plain.Close()
	principal, home, redirect := "", "", ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			others.Add(1)
		}
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = fmt.Fprintf(w, `<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:response><D:href>/</D:href><D:propstat><D:prop>`+
			`<D:current-user-principal><D:href>%s</D:href></D:current-user-principal><C:calendar-home-set><D:href>%s</D:href></C:calendar-home-set>`+
			`</D:prop></D:propstat></D:response></D:multistatus>`, principal, home)
	}))
	defer srv.Close()

	// The test's own server stands for example.com and www.example.com;
	// everything else is dialled as in production.
	tr := dial.Transport(dial.Services)
	guarded := tr.DialContext
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasSuffix(address, "example.com:443") {
			address = srv.Listener.Addr().String()
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
		return guarded(ctx, network, address)
	}
	open := func(token func(context.Context) (string, error)) error {
		_, err := Open(context.Background(), Config{Endpoint: "https://example.com/dav/", User: "ada@example.com", Password: "pw", Token: token,
			HTTPClient: &http.Client{Transport: tr}})
		return err
	}
	insideTLS := "https://" + srv.Listener.Addr().String() + "/"
	for _, c := range []struct {
		name, principal, home, redirect string
		want                            error
	}{
		{"an http principal", plain.URL + "/p", "/h", "", errNotHTTPS},
		{"an http home", "/p", plain.URL + "/h", "", errNotHTTPS},
		{"an http principal on the metadata address", "http://169.254.169.254/", "/h", "", errNotHTTPS},
		{"a principal inside", insideTLS, "/h", "", dial.ErrBlocked},
		{"a home inside", "/p", insideTLS, "", dial.ErrBlocked},
		{"a redirect inside", "", "", insideTLS, dial.ErrBlocked},
		{"a principal on port 22", "https://8.8.8.8:22/", "/h", "", dial.ErrBlocked},
	} {
		principal, home, redirect = c.principal, c.home, c.redirect
		if err := open(nil); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if inside.Load() != 0 || others.Load() != 0 {
		t.Errorf("%d requests over http, %d to another host", inside.Load(), others.Load())
	}

	// A password follows the account to another host. A bearer does not.
	principal, home, redirect = "https://www.example.com/p", "/h", ""
	if err := open(nil); errors.Is(err, errOtherHost) || others.Load() == 0 {
		t.Errorf("with a password: %v, %d requests to the other host", err, others.Load())
	}
	others.Store(0)
	if err := open(func(context.Context) (string, error) { return "tok", nil }); !errors.Is(err, errOtherHost) || others.Load() != 0 {
		t.Errorf("with a bearer: %v, %d requests to the other host", err, others.Load())
	}
}

// Without a client of its own, a driver connects to public addresses only.
func TestTheDefaultClientIsGuarded(t *testing.T) {
	_, err := Open(context.Background(), Config{Endpoint: "https://127.0.0.1/dav/", User: "u", Password: "p"})
	if !errors.Is(err, dial.ErrBlocked) {
		t.Fatal(err)
	}
}
