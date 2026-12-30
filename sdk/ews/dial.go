// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package ews

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrBlocked is a server at an address this service will not connect to.
var ErrBlocked = errors.New("the server's address is not on the public internet")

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

// publicOnly refuses a connection by the address actually being dialled,
// after the name was resolved, so a name that resolves to an inside address
// (or to a different one the second time) gets nowhere. The server is named
// by the holder or by their domain's own records: without this, either could
// aim this service at the network it runs in.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !public(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlocked, address)
	}
	if ap.Port() != 443 {
		return fmt.Errorf("%w: only port 443 is used", ErrBlocked)
	}
	return nil
}

func guardedDial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, Control: publicOnly}
	return d.DialContext(ctx, network, address)
}
