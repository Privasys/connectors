// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package configure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// The runtime's gate is in its memory: after every restart it holds the
// deployment at 503 again, even though the settings are on the sealed volume
// and this process has loaded them. The runtime lifts it on a successful POST
// /configure, or when the container itself says it is configured. A
// deployment that found its settings at boot says so; otherwise the owner has
// to configure it again after each restart.
//
// Only the container's own token can do this, for its own name, and it is
// nothing the container could not do at any time: the gate keeps an
// unconfigured deployment from serving by accident, not from itself.

const (
	resumeAttempts    = 8
	resumeAttemptWait = 30 * time.Second
)

// resumePause is the wait after the first failed attempt; it doubles each time.
var resumePause = time.Second

var errNoRuntime = errors.New("no runtime manager in the environment")

// resumer lifts the runtime's gate. Replaced in tests.
var resumer = func(ctx context.Context) error {
	return liftRuntimeGate(ctx, os.Getenv("PRIVASYS_MANAGER_URL"),
		os.Getenv("PRIVASYS_CONTAINER_NAME"), os.Getenv("PRIVASYS_CONTAINER_TOKEN"))
}

// resume runs in the background from NewGate when stored settings were found,
// calling lift until it succeeds. The runtime answers only once it has
// finished loading the container, so the first attempts may wait or fail; it
// keeps trying for a few minutes, waiting pause, then twice as long each time.
func resume(ctx context.Context, lift func(context.Context) error, pause time.Duration) {
	for attempt := 1; ; attempt++ {
		err := lift(ctx)
		switch {
		case err == nil:
			log.Print("configure: settings restored from the volume; the runtime serves this deployment again")
			return
		case errors.Is(err, errNoRuntime):
			return // run outside the platform: there is no gate to lift
		case attempt == resumeAttempts:
			log.Printf("configure: could not tell the runtime the settings were restored, so it answers 503 until /configure is called again: %v", err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, 30*time.Second)
	}
}

// liftRuntimeGate calls POST {manager}/api/v1/containers/{name}/config-complete
// with the container's own token.
func liftRuntimeGate(ctx context.Context, base, name, token string) error {
	base, name, token = strings.TrimRight(strings.TrimSpace(base), "/"), strings.TrimSpace(name), strings.TrimSpace(token)
	if base == "" || name == "" || token == "" {
		return errNoRuntime
	}
	ctx, cancel := context.WithTimeout(ctx, resumeAttemptWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		base+"/api/v1/containers/"+url.PathEscape(name)+"/config-complete", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Transport: &http.Transport{
		// Straight to the manager: never through the app's egress proxy.
		Proxy: nil,
		// Not sdk/dial, on purpose: this address is inside, and the platform's.
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("config-complete: %d %s", resp.StatusCode, strings.TrimSpace(string(detail)))
	}
	return nil
}
