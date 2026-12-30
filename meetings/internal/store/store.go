// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package store is the shape of a meetings credential, kept by the sdk's
// in-memory store for as long as this process lives and nowhere else.
//
// One mode only: an OAuth sign-in, at Zoom or at Microsoft. The refresh
// token is the one thing this service needs the wallet to keep for it: the
// holder never typed it, and without it the credential would not outlive
// one access token.
package store

import (
	"crypto/sha256"
	"slices"
	"time"

	"github.com/Privasys/connectors/sdk/credential"
)

// ErrNoAccount means this holder's credential is not in memory.
var ErrNoAccount = credential.ErrNone

// Account is one connected meetings account.
//
// RefreshToken and AccessToken are the credential and are never returned by
// any API surface: the connector reads them to dial and nothing else.
// Everything else exists so a holder can be shown what they connected.
type Account struct {
	// Provider is meet.ProviderZoom or meet.ProviderTeams.
	Provider string `json:"provider"`
	// User is the address the account signed in as, and Name what the
	// provider calls it.
	User     string    `json:"user"`
	Name     string    `json:"name,omitempty"`
	LinkedAt time.Time `json:"linked_at"`

	// Never serialised, whatever asks: Redacted is belt and braces.
	RefreshToken string    `json:"-"`
	AccessToken  string    `json:"-"`
	Expiry       time.Time `json:"-"`

	// replaced holds hashes of the refresh tokens this one succeeded in this
	// process, oldest first, so that a wallet still holding one of them can
	// be told from one that never had any.
	replaced [][sha256.Size]byte
}

// maxReplaced bounds the list. A provider renews hourly at most, so this is
// several weeks of constant use; an older token goes to the provider.
const maxReplaced = 1000

// Renew takes the tokens a renewal answered with, remembering the refresh
// token they replace. A provider that does not rotate it may answer with none.
func (a *Account) Renew(refreshToken, accessToken string, expiry time.Time) {
	a.AccessToken, a.Expiry = accessToken, expiry
	if refreshToken == "" || refreshToken == a.RefreshToken {
		return
	}
	if a.RefreshToken != "" {
		kept := a.replaced
		if len(kept) >= maxReplaced {
			kept = kept[len(kept)-maxReplaced+1:]
		}
		// A new slice: accounts are copied by value and must not share one.
		a.replaced = append(append(make([][sha256.Size]byte, 0, len(kept)+1), kept...), sha256.Sum256([]byte(a.RefreshToken)))
	}
	a.RefreshToken = refreshToken
}

// Issued says the refresh token is this account's current one, or one it
// succeeded here.
func (a Account) Issued(refreshToken string) bool {
	if refreshToken == "" || a.RefreshToken == "" {
		return false
	}
	h := sha256.Sum256([]byte(refreshToken))
	return h == sha256.Sum256([]byte(a.RefreshToken)) || slices.Contains(a.replaced, h)
}

// Redacted is the account as anything outside this package may see it.
func (a Account) Redacted() Account {
	a.RefreshToken, a.AccessToken, a.replaced = "", "", nil
	a.Expiry = time.Time{}
	return a
}

// Store keeps one account per subject.
type Store = credential.Store[Account]

// Memory is the in-process store, and the only one.
type Memory = credential.Memory[Account]

func NewMemory() *Memory { return credential.NewMemory[Account]() }
