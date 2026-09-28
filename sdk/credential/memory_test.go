// Copyright (c) Privasys. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package credential

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// account stands in for whatever shape a connector keeps.
type account struct {
	User   string
	Secret string
}

func TestMemoryKeepsOneCredentialPerAccount(t *testing.T) {
	m := NewMemory[account]()
	ctx := context.Background()

	if _, err := m.Get(ctx, "user-1", ""); !errors.Is(err, ErrNone) {
		t.Fatalf("an unknown subject is ErrNone, got %v", err)
	}
	_ = m.Put(ctx, "user-1", "A@Example.com", account{User: "a@example.com", Secret: "pw-1"})
	_ = m.Put(ctx, "user-2", "b@example.com", account{User: "b@example.com", Secret: "pw-2"})

	// One account: named or not, it is the one.
	for _, name := range []string{"", "a@example.com", " A@EXAMPLE.COM "} {
		if a, err := m.Get(ctx, "user-1", name); err != nil || a.Secret != "pw-1" {
			t.Fatalf("Get(%q) = %+v, %v", name, a, err)
		}
	}
	// Connecting the same account again replaces it.
	_ = m.Put(ctx, "user-1", "a@example.com", account{User: "a@example.com", Secret: "pw-3"})
	if a, _ := m.Get(ctx, "user-1", "a@example.com"); a.Secret != "pw-3" {
		t.Fatalf("a second Put of the same account should replace, got %+v", a)
	}
	if a, _ := m.Get(ctx, "user-2", ""); a.User != "b@example.com" {
		t.Fatalf("another subject was touched: %+v", a)
	}
}

// Several accounts are several credentials, and "" never picks one of them.
func TestMemorySeveralAccountsAreNeverGuessed(t *testing.T) {
	m := NewMemory[account]()
	ctx := context.Background()
	_ = m.Put(ctx, "user-1", "work@corp.example", account{User: "work@corp.example"})
	_ = m.Put(ctx, "user-1", "me@home.example", account{User: "me@home.example"})

	if _, err := m.Get(ctx, "user-1", ""); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("two accounts and none named must be ErrAmbiguous, got %v", err)
	}
	if a, err := m.Get(ctx, "user-1", "work@corp.example"); err != nil || a.User != "work@corp.example" {
		t.Fatalf("named account: %+v %v", a, err)
	}
	if _, err := m.Get(ctx, "user-1", "other@x.example"); !errors.Is(err, ErrNone) {
		t.Fatalf("an account not connected is ErrNone, got %v", err)
	}
	if got := m.Accounts(ctx, "user-1"); !reflect.DeepEqual(got, []string{"me@home.example", "work@corp.example"}) {
		t.Fatalf("Accounts = %v", got)
	}
}

func TestMemoryDeleteForgetsOnlyThatAccount(t *testing.T) {
	m := NewMemory[account]()
	ctx := context.Background()
	_ = m.Put(ctx, "user-1", "a@example.com", account{User: "a@example.com"})
	_ = m.Put(ctx, "user-1", "c@example.com", account{User: "c@example.com"})
	_ = m.Put(ctx, "user-2", "b@example.com", account{User: "b@example.com"})

	if err := m.Delete(ctx, "user-1", "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, "user-1", "a@example.com"); !errors.Is(err, ErrNone) {
		t.Fatalf("deleted account still present: %v", err)
	}
	if a, err := m.Get(ctx, "user-1", ""); err != nil || a.User != "c@example.com" {
		t.Fatalf("the other account of the same holder went with it: %+v %v", a, err)
	}
	if _, err := m.Get(ctx, "user-2", ""); err != nil {
		t.Fatalf("the other subject went with it: %v", err)
	}
	// Deleting what is not there is not an error: the outcome is the same.
	if err := m.Delete(ctx, "user-3", "x@example.com"); err != nil {
		t.Fatalf("deleting an absent account: %v", err)
	}
	_ = m.Delete(ctx, "user-1", "c@example.com")
	if len(m.Accounts(ctx, "user-1")) != 0 {
		t.Fatal("the last account deleted leaves the holder with none")
	}
}

func TestMemoryCloseForgetsEveryone(t *testing.T) {
	m := NewMemory[account]()
	ctx := context.Background()
	_ = m.Put(ctx, "user-1", "a@example.com", account{User: "a@example.com"})
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, "user-1", ""); !errors.Is(err, ErrNone) {
		t.Fatalf("Close left a credential behind: %v", err)
	}
	_ = m.Put(ctx, "user-1", "a@example.com", account{User: "a@example.com"})
	if _, err := m.Get(ctx, "user-1", ""); err != nil {
		t.Fatal("the store must stay usable after Close")
	}
}
