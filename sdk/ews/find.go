// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package ews

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Finder looks for a company's own Exchange server from an address. Probe is
// replaceable so a test never touches the network.
type Finder struct {
	Probe func(ctx context.Context, endpoint string) bool
}

// DefaultFinder asks the servers themselves.
func DefaultFinder() *Finder { return &Finder{Probe: probe} }

// Hosts are the names tried, best first, all inside the address's own
// domain. Most companies publish the web services under one of them; for the
// rest the holder names the server.
func Hosts(domain string) []string {
	return []string{"autodiscover." + domain, "mail." + domain, "exchange." + domain, "webmail." + domain, "owa." + domain, domain}
}

// Find returns the web services URL of the domain's own Exchange server, or
// "". No sign-in is sent: the server is recognised by how it asks for one,
// and only names inside the domain are tried, with their certificates
// checked, so an address cannot send this service to a stranger.
func (f *Finder) Find(ctx context.Context, domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if f == nil || f.Probe == nil || domain == "" || strings.ContainsAny(domain, "/:@?#%\\ ") {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	hosts := Hosts(domain)
	found := make([]bool, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Go(func() { found[i] = f.Probe(ctx, "https://"+h+"/EWS/Exchange.asmx") })
	}
	wg.Wait()
	for i, h := range hosts {
		if found[i] {
			return "https://" + h + "/EWS/Exchange.asmx"
		}
	}
	return ""
}

func probe(ctx context.Context, endpoint string) bool {
	tr := NewTransport()
	defer tr.CloseIdleConnections()
	return probeWith(ctx, &http.Client{Transport: tr, CheckRedirect: noRedirect}, endpoint)
}

// probeWith says the endpoint asks for a sign-in the way Exchange does.
func probeWith(ctx context.Context, cl *http.Client, endpoint string) bool {
	res, err := post(ctx, cl, endpoint, nil, "", 1<<20)
	return err == nil && res.status == http.StatusUnauthorized && ntlmScheme(res.schemes) != ""
}
