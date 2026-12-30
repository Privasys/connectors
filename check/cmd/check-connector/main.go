// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Command check-connector is an app for the test platform that uses the
// connectors there the way an agent does. See ../../README.md.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/Privasys/connectors/check"
	"github.com/Privasys/connectors/sdk/broker"
	"github.com/Privasys/connectors/sdk/drive"
)

func main() {
	targets := check.Targets()
	for i := range targets {
		t := &targets[i]
		b, err := broker.New(t.Name)
		if err != nil {
			log.Fatalf("%s: %v; this app runs on the platform only", t.Name, err)
		}
		// Attested, both ways: the connector's quote is checked with the
		// attestation server and its app id is pinned, and the connector
		// learns which app is calling.
		tr, err := drive.NewTransport(t.Host, t.AppID, "")
		if err != nil {
			log.Fatalf("%s: %v", t.Name, err)
		}
		if !tr.Mutual() {
			log.Fatalf("%s: this app cannot prove what it is", t.Name)
		}
		t.Approval, t.HTTP = b, &http.Client{Timeout: 2 * time.Minute, Transport: tr}
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8000"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           check.Handler(targets, os.Getenv("PRIVASYS_CONFIGURE_GRANT") == "1"),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
	}
	log.Printf("check-connector listening on :%s", port)
	log.Fatal(srv.ListenAndServe())
}
