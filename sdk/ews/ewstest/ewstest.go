// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package ewstest is an Exchange server for a connector's tests: it answers
// each request with the XML the test gives for its operation.
package ewstest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/Privasys/connectors/sdk/ews"
)

var operation = regexp.MustCompile(`<s:Body><m:([A-Za-z]+)`)

// New serves answer, which gets the operation and the whole request, and
// returns how to open it. The sign-in is Basic, with the password "pw": the
// real one is tested where it is written.
func New(t *testing.T, answer func(op, request string) string) ews.Config {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p, ok := r.BasicAuth(); !ok || p != "pw" {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		op := "none"
		if m := operation.FindSubmatch(body); m != nil {
			op = string(m[1])
		}
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:`+op+
			`Response xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><m:ResponseMessages>`+
			answer(op, string(body))+`</m:ResponseMessages></m:`+op+`Response></s:Body></s:Envelope>`)
	}))
	t.Cleanup(srv.Close)
	tr := ews.NewTransport()
	tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	return ews.Config{Endpoint: "https://example.com", Mailbox: "ada@corp.example", User: "ada@corp.example", Password: "pw", AllowBasic: true, Transport: tr}
}

// OK wraps a successful result, Error a refused one.
func OK(op, inner string) string {
	return `<m:` + op + `ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>` + inner + `</m:` + op + `ResponseMessage>`
}

func Error(op, code string) string {
	return `<m:` + op + `ResponseMessage ResponseClass="Error"><m:MessageText>refused</m:MessageText><m:ResponseCode>` + code + `</m:ResponseCode></m:` + op + `ResponseMessage>`
}
