// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package acme

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDefaultBackoff(t *testing.T) {
	tt := []struct {
		nretry     int
		retryAfter string        // Retry-After header
		out        time.Duration // expected min; max = min + jitter
	}{
		{-1, "", time.Second},       // verify the lower bound is 1
		{0, "", time.Second},        // verify the lower bound is 1
		{100, "", 10 * time.Second}, // verify the ceiling
		{1, "3600", time.Hour},      // verify the header value is used
		{1, "", 1 * time.Second},
		{2, "", 2 * time.Second},
		{3, "", 4 * time.Second},
		{4, "", 8 * time.Second},
	}
	for i, test := range tt {
		r := httptest.NewRequest("GET", "/", nil)
		resp := &http.Response{Header: http.Header{}}
		if test.retryAfter != "" {
			resp.Header.Set("Retry-After", test.retryAfter)
		}
		d := defaultBackoff(test.nretry, r, resp)
		max := test.out + time.Second // + max jitter
		if d < test.out || max < d {
			t.Errorf("%d: defaultBackoff(%v) = %v; want between %v and %v", i, test.nretry, d, test.out, max)
		}
	}
}

func TestErrorResponse(t *testing.T) {
	s := `{
		"status": 400,
		"type": "urn:acme:error:xxx",
		"detail": "text"
	}`
	res := &http.Response{
		StatusCode: 400,
		Status:     "400 Bad Request",
		Body:       io.NopCloser(strings.NewReader(s)),
		Header:     http.Header{"X-Foo": {"bar"}},
	}
	err := responseError(res)
	v, ok := err.(*Error)
	if !ok {
		t.Fatalf("err = %+v (%T); want *Error type", err, err)
	}
	if v.StatusCode != 400 {
		t.Errorf("v.StatusCode = %v; want 400", v.StatusCode)
	}
	if v.ProblemType != "urn:acme:error:xxx" {
		t.Errorf("v.ProblemType = %q; want urn:acme:error:xxx", v.ProblemType)
	}
	if v.Detail != "text" {
		t.Errorf("v.Detail = %q; want text", v.Detail)
	}
	if !reflect.DeepEqual(v.Header, res.Header) {
		t.Errorf("v.Header = %+v; want %+v", v.Header, res.Header)
	}
}

func TestPostWithRetries(t *testing.T) {
	var count int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce%d", count))
		if r.Method == "HEAD" {
			// We expect the client to do 2 head requests to fetch
			// nonces, one to start and another after getting badNonce
			return
		}

		head, err := decodeJWSHead(r.Body)
		switch {
		case err != nil:
			t.Errorf("decodeJWSHead: %v", err)
		case head.Nonce == "":
			t.Error("head.Nonce is empty")
		case head.Nonce == "nonce1":
			// Return a badNonce error to force the call to retry.
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"type":"urn:ietf:params:acme:error:badNonce"}`))
			return
		}
		// Make client.Authorize happy; we're not testing its result.
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"status":"valid"}`))
	}))
	defer ts.Close()

	client := &Client{
		Key:          testKey,
		DirectoryURL: ts.URL,
		dir:          &Directory{AuthzURL: ts.URL},
	}
	// This call will fail with badNonce, causing a retry
	if _, err := client.Authorize(context.Background(), "example.com"); err != nil {
		t.Errorf("client.Authorize 1: %v", err)
	}
	if count != 3 {
		t.Errorf("total requests count: %d; want 3", count)
	}
}

func TestRetryErrorType(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte(`{"type":"rateLimited"}`))
	}))
	defer ts.Close()

	client := &Client{
		Key: testKey,
		RetryBackoff: func(n int, r *http.Request, res *http.Response) time.Duration {
			// Do no retries.
			return 0
		},
		dir: &Directory{AuthzURL: ts.URL},
	}

	t.Run("post", func(t *testing.T) {
		testRetryErrorType(t, func() error {
			_, err := client.Authorize(context.Background(), "example.com")
			return err
		})
	})
	t.Run("get", func(t *testing.T) {
		testRetryErrorType(t, func() error {
			_, err := client.GetAuthorization(context.Background(), ts.URL)
			return err
		})
	})
}

func testRetryErrorType(t *testing.T, callClient func() error) {
	t.Helper()
	err := callClient()
	if err == nil {
		t.Fatal("client.Authorize returned nil error")
	}
	acmeErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("err is %v (%T); want *Error", err, err)
	}
	if acmeErr.StatusCode != http.StatusTooManyRequests {
		t.Errorf("acmeErr.StatusCode = %d; want %d", acmeErr.StatusCode, http.StatusTooManyRequests)
	}
	if acmeErr.ProblemType != "rateLimited" {
		t.Errorf("acmeErr.ProblemType = %q; want 'rateLimited'", acmeErr.ProblemType)
	}
}

func TestRetryBackoffArgs(t *testing.T) {
	const resCode = http.StatusInternalServerError
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "test-nonce")
		w.WriteHeader(resCode)
	}))
	defer ts.Close()

	// Canceled in backoff.
	ctx, cancel := context.WithCancel(context.Background())

	var nretry int
	backoff := func(n int, r *http.Request, res *http.Response) time.Duration {
		nretry++
		if n != nretry {
			t.Errorf("n = %d; want %d", n, nretry)
		}
		if nretry == 3 {
			cancel()
		}

		if r == nil {
			t.Error("r is nil")
		}
		if res.StatusCode != resCode {
			t.Errorf("res.StatusCode = %d; want %d", res.StatusCode, resCode)
		}
		return time.Millisecond
	}

	client := &Client{
		Key:          testKey,
		RetryBackoff: backoff,
		dir:          &Directory{AuthzURL: ts.URL},
	}
	if _, err := client.Authorize(ctx, "example.com"); err == nil {
		t.Error("err is nil")
	}
	if nretry != 3 {
		t.Errorf("nretry = %d; want 3", nretry)
	}
}

func TestUserAgent(t *testing.T) {
	for _, custom := range []string{"", "CUSTOM_UA"} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Log(r.UserAgent())
			if s := "golang.org/x/crypto/acme"; !strings.Contains(r.UserAgent(), s) {
				t.Errorf("expected User-Agent to contain %q, got %q", s, r.UserAgent())
			}
			if !strings.Contains(r.UserAgent(), custom) {
				t.Errorf("expected User-Agent to contain %q, got %q", custom, r.UserAgent())
			}

			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"newOrder": "sure"}`))
		}))
		defer ts.Close()

		client := &Client{
			Key:          testKey,
			DirectoryURL: ts.URL,
			UserAgent:    custom,
		}
		if _, err := client.Discover(context.Background()); err != nil {
			t.Errorf("client.Discover: %v", err)
		}
	}
}

func TestAccountKidLoop(t *testing.T) {
	// if Client.postNoRetry is called with a nil key argument
	// then Client.Key must be set, otherwise we fall into an
	// infinite loop (which also causes a deadlock).
	client := &Client{dir: &Directory{OrderURL: ":)"}}
	_, _, err := client.postNoRetry(context.Background(), nil, "", nil)
	if err == nil {
		t.Fatal("Client.postNoRetry didn't fail with a nil key")
	}
	expected := "acme: Client.Key must be populated to make POST requests"
	if err.Error() != expected {
		t.Fatalf("Unexpected error returned: wanted %q, got %q", expected, err.Error())
	}
}

func TestRetry404Reads(t *testing.T) {
	t.Run("GET retries 404 when RetryBackoff returns positive duration", func(t *testing.T) {
		var getCalls int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("unexpected method %s", r.Method)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			getCalls++
			if getCalls < 3 {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"not found yet"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"newNonce":"https://example.com/nonce","newOrder":"https://example.com/order"}`))
		}))
		defer ts.Close()

		var backoffCalls int
		client := &Client{
			DirectoryURL: ts.URL,
			RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
				backoffCalls++
				if n != backoffCalls {
					t.Errorf("n = %d; want %d", n, backoffCalls)
				}
				if r.Method != http.MethodGet {
					t.Errorf("backoff request method = %s; want GET", r.Method)
				}
				if resp.StatusCode != http.StatusNotFound {
					t.Errorf("resp.StatusCode = %d; want 404", resp.StatusCode)
				}
				return time.Millisecond
			},
		}
		dir, err := client.Discover(context.Background())
		if err != nil {
			t.Fatalf("Discover failed: %v", err)
		}
		if dir.NonceURL != "https://example.com/nonce" {
			t.Errorf("dir.NonceURL = %q; want https://example.com/nonce", dir.NonceURL)
		}
		if getCalls != 3 {
			t.Errorf("getCalls = %d; want 3", getCalls)
		}
		if backoffCalls != 2 {
			t.Errorf("backoffCalls = %d; want 2", backoffCalls)
		}
	})

	t.Run("postAsGet retries 404 when RetryBackoff returns positive duration", func(t *testing.T) {
		var postCalls int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", postCalls+1))
			if r.Method == http.MethodHead {
				return
			}
			if r.Method != http.MethodPost {
				t.Errorf("unexpected method %s", r.Method)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			postCalls++
			if postCalls < 3 {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"order not replicated yet"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"pending","finalize":"https://example.com/finalize"}`))
		}))
		defer ts.Close()

		var backoffCalls int
		client := &Client{
			Key:          testKey,
			DirectoryURL: ts.URL,
			KID:          KeyID(ts.URL + "/acct/1"),
			dir:          &Directory{NonceURL: ts.URL + "/nonce", OrderURL: ts.URL + "/new-order"},
			RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
				backoffCalls++
				if r.Method != http.MethodPost {
					t.Errorf("backoff request method = %s; want POST", r.Method)
				}
				if resp.StatusCode != http.StatusNotFound {
					t.Errorf("resp.StatusCode = %d; want 404", resp.StatusCode)
				}
				return time.Millisecond
			},
		}
		order, err := client.GetOrder(context.Background(), ts.URL+"/order/123")
		if err != nil {
			t.Fatalf("GetOrder failed: %v", err)
		}
		if order.Status != StatusPending {
			t.Errorf("order.Status = %q; want %q", order.Status, StatusPending)
		}
		if postCalls != 3 {
			t.Errorf("postCalls = %d; want 3", postCalls)
		}
		if backoffCalls != 2 {
			t.Errorf("backoffCalls = %d; want 2", backoffCalls)
		}
	})

	t.Run("mutating POST does not retry 404", func(t *testing.T) {
		var postCalls int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "nonce-1")
			if r.Method == http.MethodHead {
				return
			}
			postCalls++
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"order missing"}`))
		}))
		defer ts.Close()

		var backoffCalls int
		client := &Client{
			Key:          testKey,
			DirectoryURL: ts.URL,
			KID:          KeyID(ts.URL + "/acct/1"),
			dir:          &Directory{NonceURL: ts.URL + "/nonce", OrderURL: ts.URL + "/new-order"},
			RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
				backoffCalls++
				if n >= 5 {
					return -1
				}
				return time.Millisecond
			},
		}
		_, err := client.AuthorizeOrder(context.Background(), []AuthzID{{Type: "dns", Value: "example.com"}})
		if err == nil {
			t.Fatal("AuthorizeOrder returned nil error; want 404 *Error")
		}
		acmeErr, ok := err.(*Error)
		if !ok || acmeErr.StatusCode != http.StatusNotFound {
			t.Fatalf("err = %v (%T); want *Error with status 404", err, err)
		}
		if postCalls != 1 {
			t.Errorf("postCalls = %d; want 1", postCalls)
		}
		if backoffCalls != 0 {
			t.Errorf("backoffCalls = %d; want 0", backoffCalls)
		}
	})

	t.Run("persistent 404 stops at RetryBackoff bound and preserves final error", func(t *testing.T) {
		for _, mode := range []string{"GET", "POST-as-GET"} {
			t.Run(mode, func(t *testing.T) {
				var reqCalls int
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", reqCalls+1))
					if r.Method == http.MethodHead {
						return
					}
					reqCalls++
					w.Header().Set("X-Trace-Attempt", fmt.Sprintf("attempt-%d", reqCalls))
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"expired #%d"}`, reqCalls)
				}))
				defer ts.Close()

				var backoffCalls int
				client := &Client{
					Key:          testKey,
					DirectoryURL: ts.URL,
					KID:          KeyID(ts.URL + "/acct/1"),
					dir:          &Directory{NonceURL: ts.URL + "/nonce"},
					RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
						backoffCalls++
						if n >= 3 {
							return -1
						}
						return time.Millisecond
					},
				}

				var err error
				if mode == "GET" {
					_, err = client.get(context.Background(), ts.URL+"/resource", wantStatus(http.StatusOK))
				} else {
					_, err = client.GetOrder(context.Background(), ts.URL+"/order/expired")
				}
				if err == nil {
					t.Fatal("expected *Error, got nil")
				}
				acmeErr, ok := err.(*Error)
				if !ok {
					t.Fatalf("err = %v (%T); want *Error", err, err)
				}
				if acmeErr.StatusCode != http.StatusNotFound {
					t.Errorf("StatusCode = %d; want 404", acmeErr.StatusCode)
				}
				if acmeErr.ProblemType != "urn:ietf:params:acme:error:malformed" {
					t.Errorf("ProblemType = %q; want malformed", acmeErr.ProblemType)
				}
				if acmeErr.Detail != "expired #3" {
					t.Errorf("Detail = %q; want 'expired #3'", acmeErr.Detail)
				}
				if got := acmeErr.Header.Get("X-Trace-Attempt"); got != "attempt-3" {
					t.Errorf("Header X-Trace-Attempt = %q; want 'attempt-3'", got)
				}
				if reqCalls != 3 || backoffCalls != 3 {
					t.Errorf("reqCalls=%d backoffCalls=%d; want both 3", reqCalls, backoffCalls)
				}
			})
		}
	})

	t.Run("RetryBackoff returning -1 performs single attempt with no retry", func(t *testing.T) {
		var reqCalls int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "nonce-1")
			if r.Method == http.MethodHead {
				return
			}
			reqCalls++
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"missing"}`))
		}))
		defer ts.Close()

		var backoffCalls int
		client := &Client{
			Key:          testKey,
			DirectoryURL: ts.URL,
			KID:          KeyID(ts.URL + "/acct/1"),
			dir:          &Directory{NonceURL: ts.URL + "/nonce"},
			RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
				backoffCalls++
				return -1
			},
		}
		_, err := client.GetAuthorization(context.Background(), ts.URL+"/authz/1")
		acmeErr, ok := err.(*Error)
		if !ok || acmeErr.StatusCode != http.StatusNotFound {
			t.Fatalf("err = %v (%T); want *Error 404", err, err)
		}
		if reqCalls != 1 {
			t.Errorf("reqCalls = %d; want 1", reqCalls)
		}
		if backoffCalls != 1 {
			t.Errorf("backoffCalls = %d; want 1", backoffCalls)
		}
	})

	t.Run("nil RetryBackoff does not retry 404 on GET or postAsGet", func(t *testing.T) {
		for _, mode := range []string{"GET", "POST-as-GET"} {
			t.Run(mode, func(t *testing.T) {
				var reqCalls int
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Replay-Nonce", "nonce-1")
					if r.Method == http.MethodHead {
						return
					}
					reqCalls++
					w.WriteHeader(http.StatusNotFound)
					w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"not found"}`))
				}))
				defer ts.Close()

				client := &Client{
					Key:          testKey,
					DirectoryURL: ts.URL,
					KID:          KeyID(ts.URL + "/acct/1"),
					dir:          &Directory{NonceURL: ts.URL + "/nonce"},
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				var err error
				if mode == "GET" {
					_, err = client.get(ctx, ts.URL+"/dir", wantStatus(http.StatusOK))
				} else {
					_, err = client.GetOrder(ctx, ts.URL+"/order/missing")
				}
				acmeErr, ok := err.(*Error)
				if !ok || acmeErr.StatusCode != http.StatusNotFound {
					t.Fatalf("err = %v (%T); want *Error 404", err, err)
				}
				if reqCalls != 1 {
					t.Errorf("reqCalls = %d; want 1", reqCalls)
				}
			})
		}
	})

	t.Run("context canceled during 404 retry backoff returns last 404 error", func(t *testing.T) {
		for _, mode := range []string{"GET", "POST-as-GET"} {
			t.Run(mode, func(t *testing.T) {
				var reqCalls int
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Replay-Nonce", "nonce-1")
					if r.Method == http.MethodHead {
						return
					}
					reqCalls++
					w.WriteHeader(http.StatusNotFound)
					w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"replica lag"}`))
				}))
				defer ts.Close()

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var backoffCalls int
				client := &Client{
					Key:          testKey,
					DirectoryURL: ts.URL,
					KID:          KeyID(ts.URL + "/acct/1"),
					dir:          &Directory{NonceURL: ts.URL + "/nonce"},
					RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
						backoffCalls++
						cancel()
						return time.Minute
					},
				}
				var err error
				if mode == "GET" {
					_, err = client.get(ctx, ts.URL+"/dir", wantStatus(http.StatusOK))
				} else {
					_, err = client.GetOrder(ctx, ts.URL+"/order/1")
				}
				acmeErr, ok := err.(*Error)
				if !ok || acmeErr.StatusCode != http.StatusNotFound {
					t.Fatalf("err = %v (%T); want *Error 404", err, err)
				}
				if reqCalls != 1 || backoffCalls != 1 {
					t.Errorf("reqCalls=%d backoffCalls=%d; want both 1", reqCalls, backoffCalls)
				}
			})
		}
	})

	t.Run("FetchCert retries 404 via postAsGet", func(t *testing.T) {
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("dummy-der")})
		var postCalls int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", postCalls+1))
			if r.Method == http.MethodHead {
				return
			}
			postCalls++
			if postCalls == 1 {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"cert not ready on replica"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write(certPEM)
		}))
		defer ts.Close()

		var backoffCalls int
		client := &Client{
			Key:          testKey,
			DirectoryURL: ts.URL,
			KID:          KeyID(ts.URL + "/acct/1"),
			dir:          &Directory{NonceURL: ts.URL + "/nonce"},
			RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
				backoffCalls++
				if n >= 5 {
					return -1
				}
				return time.Millisecond
			},
		}
		chain, err := client.FetchCert(context.Background(), ts.URL+"/cert/1", false)
		if err != nil {
			t.Fatalf("FetchCert failed: %v", err)
		}
		if len(chain) != 1 || string(chain[0]) != "dummy-der" {
			t.Fatalf("unexpected cert chain: %q", chain)
		}
		if postCalls != 2 || backoffCalls != 1 {
			t.Errorf("postCalls=%d backoffCalls=%d; want 2 and 1", postCalls, backoffCalls)
		}
	})

	t.Run("mutating POST with slice payload does not panic or retry 404", func(t *testing.T) {
		var postCalls int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Replay-Nonce", "nonce-1")
			if r.Method == http.MethodHead {
				return
			}
			postCalls++
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"type":"urn:ietf:params:acme:error:malformed","detail":"challenge gone"}`))
		}))
		defer ts.Close()

		var backoffCalls int
		client := &Client{
			Key:          testKey,
			DirectoryURL: ts.URL,
			KID:          KeyID(ts.URL + "/acct/1"),
			dir:          &Directory{NonceURL: ts.URL + "/nonce"},
			RetryBackoff: func(n int, r *http.Request, resp *http.Response) time.Duration {
				backoffCalls++
				if n >= 5 {
					return -1
				}
				return time.Millisecond
			},
		}
		_, err := client.Accept(context.Background(), &Challenge{
			URI:     ts.URL + "/chall/1",
			Payload: json.RawMessage("{}"),
		})
		acmeErr, ok := err.(*Error)
		if !ok || acmeErr.StatusCode != http.StatusNotFound {
			t.Fatalf("err = %v (%T); want *Error 404", err, err)
		}
		if postCalls != 1 || backoffCalls != 0 {
			t.Errorf("postCalls=%d backoffCalls=%d; want 1 and 0", postCalls, backoffCalls)
		}
	})
}
