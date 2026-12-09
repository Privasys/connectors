// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package configure

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiftRuntimeGateCallsConfigComplete(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
	}))
	defer srv.Close()

	if err := liftRuntimeGate(context.Background(), srv.URL+"/", "mail-connector", " tok "); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodPost || got.URL.Path != "/api/v1/containers/mail-connector/config-complete" {
		t.Errorf("got %s %s", got.Method, got.URL.Path)
	}
	if h := got.Header.Get("Authorization"); h != "Bearer tok" {
		t.Errorf("Authorization = %q", h)
	}
}

func TestLiftRuntimeGateReportsRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "expected Bearer PRIVASYS_CONTAINER_TOKEN", http.StatusUnauthorized)
	}))
	defer srv.Close()
	if err := liftRuntimeGate(context.Background(), srv.URL, "x", "bad"); err == nil {
		t.Error("a refused call reported success")
	}
}

func TestLiftRuntimeGateOutsideThePlatform(t *testing.T) {
	for _, env := range [][3]string{{"", "x", "t"}, {"http://m", "", "t"}, {"http://m", "x", ""}} {
		if err := liftRuntimeGate(context.Background(), env[0], env[1], env[2]); !errors.Is(err, errNoRuntime) {
			t.Errorf("%q: err = %v, want errNoRuntime", env, err)
		}
	}
}

func TestResumeRetriesUntilTheRuntimeAnswers(t *testing.T) {
	var calls atomic.Int32
	resume(context.Background(), func(context.Context) error {
		if calls.Add(1) < 3 {
			return errors.New("not loaded yet")
		}
		return nil
	}, time.Millisecond)
	if n := calls.Load(); n != 3 {
		t.Errorf("calls = %d, want 3", n)
	}
}

func TestResumeGivesUp(t *testing.T) {
	var calls atomic.Int32
	resume(context.Background(), func(context.Context) error {
		calls.Add(1)
		return errors.New("refused")
	}, time.Millisecond)
	if n := calls.Load(); n != resumeAttempts {
		t.Errorf("calls = %d, want %d", n, resumeAttempts)
	}
}

func TestResumeStopsOutsideThePlatform(t *testing.T) {
	var calls atomic.Int32
	resume(context.Background(), func(context.Context) error {
		calls.Add(1)
		return errNoRuntime
	}, time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Errorf("calls = %d, want 1", n)
	}
}

// Not parallel: it replaces the package's resumer, which NewGate reads.
func TestNewGateResumesOnlyWithStoredSettings(t *testing.T) {
	called := make(chan struct{}, 2)
	old := resumer
	resumer = func(context.Context) error {
		called <- struct{}{}
		return nil
	}
	defer func() { resumer = old }()

	NewGate("unused", settings{}, false)
	select {
	case <-called:
		t.Fatal("an unconfigured deployment told the runtime it was configured")
	case <-time.After(50 * time.Millisecond):
	}

	NewGate("unused", settings{}, true)
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("stored settings were found but the runtime was not told")
	}
}
