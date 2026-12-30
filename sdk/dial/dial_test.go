// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package dial

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var inside = []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
	"255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "2002:a00:1::", "fd20:ce::254"}

func TestOnlyPublicAddresses(t *testing.T) {
	for _, s := range inside {
		if public(netip.MustParseAddr(s)) {
			t.Errorf("%s passes as public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111"} {
		if !public(netip.MustParseAddr(s)) {
			t.Errorf("%s is refused", s)
		}
	}
}

func TestPorts(t *testing.T) {
	for port, want := range map[uint16][2]bool{443: {true, true}, 993: {false, true}, 8443: {false, true}, 1024: {false, true},
		22: {}, 25: {}, 80: {}, 143: {}, 1023: {}, 0: {}} {
		if got := [2]bool{HTTPS(port), Services(port)}; got != want {
			t.Errorf("port %d: %v", port, got)
		}
	}
}

// Whatever the address, and whether or not anything answers there, the
// refusal is the same and names no address.
func TestEveryRefusalReadsTheSame(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targets := []string{ln.Addr().String(), "localhost:443", "8.8.8.8:22"}
	for _, ip := range inside {
		targets = append(targets, net.JoinHostPort(ip, "443"))
	}
	for _, target := range targets {
		c, err := Public(Services)(context.Background(), "tcp", target)
		if c != nil || err != ErrBlocked {
			t.Errorf("%s: %v", target, err)
		}
	}
	cl := &http.Client{Transport: Transport(Services), Timeout: 5 * time.Second}
	if _, err := cl.Get("https://localhost/"); !errors.Is(err, ErrBlocked) || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "::1") {
		t.Errorf("over HTTP: %v", err)
	}
}

// A name that was public when it was looked at, and is inside when it is
// dialled.
func TestANameThatMovesInsideIsRefused(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5 // the root label, the type and the class
			if end > n {
				continue
			}
			out := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:end]...)
			if buf[end-3] == 1 { // A
				ip := []byte{10, 0, 0, 1}
				if asked.Add(1) == 1 {
					ip = []byte{8, 8, 8, 8}
				}
				out[7] = 1
				out = append(append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4), ip...)
			}
			_, _ = pc.WriteTo(out, from)
		}
	}()
	resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	defer func() { resolver = nil }()
	first, err := resolver.LookupNetIP(context.Background(), "ip4", "moving.example.")
	if err != nil || len(first) != 1 || !public(first[0]) {
		t.Fatalf("the first lookup: %v %v", first, err)
	}
	if _, err := Public(Services)(context.Background(), "tcp4", "moving.example.:443"); err != ErrBlocked {
		t.Fatalf("the second: %v", err)
	}
}
