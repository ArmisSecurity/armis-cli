package httpclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestNewClient(t *testing.T) {
	t.Run("uses default timeout when not specified", func(t *testing.T) {
		cfg := Config{}
		client := NewClient(cfg)

		if client.httpClient.Timeout != 30*time.Second {
			t.Errorf("Expected default timeout of 30s, got %v", client.httpClient.Timeout)
		}
	})

	t.Run("uses custom timeout", func(t *testing.T) {
		cfg := Config{
			Timeout: 60 * time.Second,
		}
		client := NewClient(cfg)

		if client.httpClient.Timeout != 60*time.Second {
			t.Errorf("Expected timeout of 60s, got %v", client.httpClient.Timeout)
		}
	})

	t.Run("disables timeout when requested", func(t *testing.T) {
		cfg := Config{
			DisableTimeout: true,
		}
		client := NewClient(cfg)

		if client.httpClient.Timeout != 0 {
			t.Errorf("Expected no timeout, got %v", client.httpClient.Timeout)
		}
	})

	t.Run("uses default retry settings", func(t *testing.T) {
		cfg := Config{}
		client := NewClient(cfg)

		if client.config.RetryMax != 3 {
			t.Errorf("Expected RetryMax of 3, got %d", client.config.RetryMax)
		}
		if client.config.RetryWaitMin != 1*time.Second {
			t.Errorf("Expected RetryWaitMin of 1s, got %v", client.config.RetryWaitMin)
		}
		if client.config.RetryWaitMax != 10*time.Second {
			t.Errorf("Expected RetryWaitMax of 10s, got %v", client.config.RetryWaitMax)
		}
	})

	t.Run("disables retry when requested", func(t *testing.T) {
		cfg := Config{
			DisableRetry: true,
		}
		client := NewClient(cfg)

		// When DisableRetry is true, RetryMax should remain 0 (not defaulted to 3)
		if client.config.RetryMax != 0 {
			t.Errorf("Expected RetryMax of 0 when DisableRetry=true, got %d", client.config.RetryMax)
		}
		if !client.config.DisableRetry {
			t.Error("Expected DisableRetry to be true")
		}
	})
}

func TestClientDo_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
	}))
	defer server.Close()

	client := NewClient(Config{
		Timeout: 5 * time.Second,
	})

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Expected no error, got %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}
}

func TestClientDo_ClientError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad request"))
	}))
	defer server.Close()

	client := NewClient(Config{
		Timeout: 5 * time.Second,
	})

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Expected no error for 4xx, got %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", resp.StatusCode)
	}
}

func TestClientDo_ServerErrorRetry(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("server error"))
		} else {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("success"))
		}
	}))
	defer server.Close()

	client := NewClient(Config{
		RetryMax:     3,
		RetryWaitMin: 10 * time.Millisecond,
		RetryWaitMax: 50 * time.Millisecond,
		Timeout:      5 * time.Second,
	})

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Expected success after retries, got error: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	if attempts != 3 {
		t.Errorf("Expected 3 attempts, got %d", attempts)
	}
}

func TestClientDo_ContextCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewClient(Config{
		Timeout: 5 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	cancel()

	_, err = client.Do(req)
	if err == nil {
		t.Error("Expected error due to context cancellation, got nil")
	}
}

func TestClientDo_PersistentServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("persistent error"))
	}))
	defer server.Close()

	client := NewClient(Config{
		RetryMax:     2,
		RetryWaitMin: 10 * time.Millisecond,
		RetryWaitMax: 50 * time.Millisecond,
		Timeout:      5 * time.Second,
	})

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	_, err = client.Do(req)
	if err == nil {
		t.Error("Expected error after exhausting retries, got nil")
	}
}

func TestClientDo_DisableRetryNoRetries(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("server error"))
	}))
	defer server.Close()

	client := NewClient(Config{
		DisableRetry: true,
		Timeout:      5 * time.Second,
	})

	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	_, err = client.Do(req)
	if err == nil {
		t.Error("Expected error on 5xx, got nil")
	}

	// With DisableRetry=true, should only make 1 attempt (no retries)
	if attempts != 1 {
		t.Errorf("Expected exactly 1 attempt with DisableRetry=true, got %d", attempts)
	}
}

func TestClientDo_RetryWithBody(t *testing.T) {
	const expectedBody = "test request body content"
	attempts := 0
	var receivedBodies []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		body, _ := io.ReadAll(r.Body)
		receivedBodies = append(receivedBodies, string(body))

		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("service unavailable"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
	}))
	defer server.Close()

	client := NewClient(Config{
		RetryMax:     3,
		RetryWaitMin: 10 * time.Millisecond,
		RetryWaitMax: 50 * time.Millisecond,
		Timeout:      5 * time.Second,
	})

	// Create request with body using bytes.NewReader which supports GetBody
	bodyReader := bytes.NewReader([]byte(expectedBody))
	req, err := http.NewRequest("POST", server.URL, bodyReader)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	// Set GetBody so the body can be regenerated for retries
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader([]byte(expectedBody))), nil
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Expected success after retry, got error: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup

	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected status 200, got %d", resp.StatusCode)
	}

	if attempts != 2 {
		t.Errorf("Expected 2 attempts, got %d", attempts)
	}

	if len(receivedBodies) != 2 {
		t.Fatalf("Expected 2 received bodies, got %d", len(receivedBodies))
	}

	// Verify both attempts received the full body
	for i, body := range receivedBodies {
		if body != expectedBody {
			t.Errorf("Attempt %d: expected body %q, got %q", i+1, expectedBody, body)
		}
	}
}

func TestClientDo_ServerErrorBodyIsNotExplainedAsProxyFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream connect error: TLS handshake timeout, proxyconnect"))
	}))
	defer server.Close()

	client := NewClient(Config{DisableRetry: true, Timeout: 5 * time.Second})
	req, err := http.NewRequest("GET", server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	proxyChoices.Store(req.URL.Host, proxyChoice{url: &url.URL{Scheme: "http", Host: "proxy.corp:8080"}})
	_, err = client.Do(req)
	if err == nil || !strings.Contains(err.Error(), "server error: 502") {
		t.Fatalf("want a server error, got %v", err)
	}
	if strings.Contains(err.Error(), "mcp doctor --network") {
		t.Errorf("5xx body was explained as a transport failure: %v", err)
	}
}

func TestClientDo_ServerErrorBodyIsCapped(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		wantTruncated bool
	}{
		{name: "a JSON error detail is kept whole", body: `{"detail":"database unavailable"}`},
		{name: "exactly at the cap is kept whole", body: strings.Repeat("a", maxErrorBodyBytes)},
		{name: "an HTML error page is cut", body: "<html>" + strings.Repeat("<p>gateway</p>\n", 1000) + "</html>", wantTruncated: true},
		// The cap falls inside the two-byte é; the cut must back off to a
		// valid boundary.
		{name: "a cut never splits a character", body: strings.Repeat("a", maxErrorBodyBytes-1) + "é" + strings.Repeat("b", 50), wantTruncated: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client := NewClient(Config{DisableRetry: true, Timeout: 5 * time.Second})
			req, err := http.NewRequest("GET", server.URL, nil)
			if err != nil {
				t.Fatalf("Failed to create request: %v", err)
			}
			_, err = client.Do(req)
			if err == nil {
				t.Fatal("want a server error")
			}
			msg := err.Error()
			if !utf8.ValidString(msg) {
				t.Errorf("the error message is not valid UTF-8: %q", msg)
			}
			if tt.wantTruncated {
				if !strings.HasSuffix(msg, "… (truncated)") {
					t.Errorf("a long body should be marked as truncated: %.120q", msg)
				}
				if len(msg) > maxErrorBodyBytes+100 {
					t.Errorf("error message is %d bytes, want about %d", len(msg), maxErrorBodyBytes)
				}
			} else if !strings.HasSuffix(msg, tt.body) {
				t.Errorf("the body should be kept whole: %.120q", msg)
			}
		})
	}
}

func TestClientDoObserved_TellsEachFailedAttempt(t *testing.T) {
	answers := []int{http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusOK}
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := answers[min(attempts, len(answers)-1)]
		attempts++
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"detail":"try ` + http.StatusText(status) + `"}`))
	}))
	defer server.Close()

	// The retries wait milliseconds, but the backoff stops once its whole
	// budget (RetryWaitMax × RetryMax) has passed, so the budget leaves a slow
	// runner time for three round trips.
	client := NewClient(Config{RetryMax: 5, RetryWaitMin: time.Millisecond, RetryWaitMax: time.Second})
	req, err := http.NewRequest(http.MethodPost, server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	var failed []error
	resp, err := client.DoObserved(req, func(attemptErr error) { failed = append(failed, attemptErr) })
	if err != nil {
		t.Fatalf("DoObserved failed: %v", err)
	}
	_ = resp.Body.Close()

	if len(failed) != 2 {
		t.Fatalf("want the 2 failed attempts, got %v", failed)
	}
	for i, want := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError} {
		var status *StatusError
		if !errors.As(failed[i], &status) || status.StatusCode != want {
			t.Errorf("attempt %d: want a *StatusError %d, got %v", i+1, want, failed[i])
		}
	}
	if !strings.Contains(failed[0].Error(), `server error: 503 - {"detail":"try Service Unavailable"}`) {
		t.Errorf("the error text must not change, got %q", failed[0])
	}
}

func TestClientDo_LastServerErrorIsAStatusError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	}))
	defer server.Close()

	client := NewClient(Config{DisableRetry: true, Timeout: 5 * time.Second})
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	var failed []error
	_, err = client.DoObserved(req, func(attemptErr error) { failed = append(failed, attemptErr) })

	var status *StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusBadGateway || status.Body != "bad gateway" {
		t.Fatalf("want a *StatusError 502, got %#v", err)
	}
	if len(failed) != 1 || failed[0] != err {
		t.Errorf("the one attempt's failure should be told too, got %v", failed)
	}
}

func TestClientDoObserved_NotToldOfASuccessOrABodyItCannotRebuild(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
	}))
	defer server.Close()
	client := NewClient(Config{RetryWaitMin: time.Millisecond, RetryWaitMax: 5 * time.Millisecond})

	req, err := http.NewRequest(http.MethodPost, server.URL, nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	told := 0
	resp, err := client.DoObserved(req, func(error) { told++ })
	if err != nil {
		t.Fatalf("a 4xx is an answer, not a failure: %v", err)
	}
	_ = resp.Body.Close()

	broken, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("x"))
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}
	broken.GetBody = func() (io.ReadCloser, error) { return nil, errors.New("no body") }
	if _, err := client.DoObserved(broken, func(error) { told++ }); err == nil {
		t.Fatal("want the body error")
	}
	if told != 0 {
		t.Errorf("told %d times, want 0", told)
	}
}
