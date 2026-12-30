// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package dial connects to servers this service was told about: by the
// holder, by the records of their domain, or by another server's answer.
//
// Clients that call a fixed provider do not need it. The broker, the Drive
// client and the runtime client do not use it on purpose: what they talk to
// is inside, and its address comes from the platform, never from a holder.
package dial

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrBlocked is a server this service will not connect to. It reads the same
// for every address, and never carries one: the caller may repeat it.
var ErrBlocked = errors.New("this server cannot be used: it has to be on the public internet, on a port this service connects to")

// notPublic are the ranges the standard library's predicates leave out:
// shared, benchmarking, protocol and documentation space, the reserved top
// of IPv4, and the IPv6 forms that carry an IPv4 address inside them.
var notPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func public(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Ports says which ports may be connected to.
type Ports func(port uint16) bool

// HTTPS is port 443 alone.
func HTTPS(port uint16) bool { return port == 443 }

// Services are the ports a mail or calendar server is found on: the standard
// ones, and any a holder's own server may use.
func Services(port uint16) bool { return port == 443 || port == 993 || port >= 1024 }

// resolver is a variable so that a test can answer in its place.
var resolver *net.Resolver

// Public returns a dial function for public addresses on these ports. It
// checks the address actually being dialled, after the name was resolved, so
// a name that resolves to an inside address (or to a different one the
// second time) gets nowhere.
func Public(ports Ports) func(ctx context.Context, network, address string) (net.Conn, error) {
	check := func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !public(ap.Addr()) || !ports(ap.Port()) {
			log.Printf("dial: %s is not public, or not on a port in use here", address)
			return ErrBlocked
		}
		return nil
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 10 * time.Second, Control: check, Resolver: resolver}
		c, err := d.DialContext(ctx, network, address)
		if errors.Is(err, ErrBlocked) {
			// Without what the dialler wraps round it, which is the address.
			return nil, ErrBlocked
		}
		return c, err
	}
}

// Transport is an HTTP transport that connects through Public, and through
// no proxy.
func Transport(ports Ports) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = Public(ports)
	return t
}
