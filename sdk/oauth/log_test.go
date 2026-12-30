// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package oauth

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

// What the log may repeat of a refusal: the two codes, never a text.
func TestOnlyCodesAreLogged(t *testing.T) {
	const secret = "a-code-or-token"
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"Microsoft names a wrong secret": {
			&oauth2.RetrieveError{ErrorCode: "invalid_client", ErrorDescription: "AADSTS7000215: Invalid client secret provided. " + secret, Body: []byte(secret)},
			"invalid_client AADSTS7000215"},
		"a provider with no number": {
			&oauth2.RetrieveError{ErrorCode: "invalid_grant", ErrorDescription: secret}, "invalid_grant"},
		"wrapped": {
			fmt.Errorf("exchange: %w", &oauth2.RetrieveError{ErrorCode: "invalid_grant"}), "invalid_grant"},
		"a code that is a text": {
			&oauth2.RetrieveError{ErrorCode: "x\n2026/01/01 forged line " + secret}, "an unrecognised error"},
		"a code with a line break after it": {
			&oauth2.RetrieveError{ErrorCode: "invalid_grant\n"}, "an unrecognised error"},
		"a number that is too long": {
			&oauth2.RetrieveError{ErrorCode: "invalid_grant", ErrorDescription: "AADSTS" + strings.Repeat("1", 40)}, "invalid_grant"},
		"a number later in the text": {
			&oauth2.RetrieveError{ErrorCode: "invalid_grant", ErrorDescription: secret + " AADSTS7000215"}, "invalid_grant"},
		"no code at all": {
			&oauth2.RetrieveError{Body: []byte(secret)}, "an unrecognised error"},
		"the provider was not reached": {
			errors.New("dial tcp: " + secret), "no usable answer from the provider"},
	} {
		if got := exchangeReason(c.err); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The callback writes the reason, and nothing of the answer or the request.
func TestTheCallbackSaysWhyItFailed(t *testing.T) {
	token := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret, PRIVATE"}`))
	}))
	defer token.Close()
	p := newFakeProvider(t)
	f, m := newFlow(t, p)
	f.provider.TokenURL = token.URL

	var out bytes.Buffer
	before := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(before)

	state := func() string {
		loc, _ := url.Parse(get(m, startOK).Header().Get("Location"))
		return loc.Query().Get("state")
	}
	st := state()
	get(m, CallbackPath+"?code=ONE-TIME&state="+st)
	if s := out.String(); !strings.Contains(s, "not exchanged: invalid_client AADSTS7000215\n") {
		t.Errorf("the log does not say why: %q", s)
	}
	st2 := state()
	get(m, CallbackPath+"?error=forged%0Aline&error_description=PRIVATE&state="+st2)
	for _, never := range []string{"PRIVATE", "ONE-TIME", "forged", st, st2} {
		if strings.Contains(out.String(), never) {
			t.Errorf("the log holds %q: %s", never, out.String())
		}
	}
}
