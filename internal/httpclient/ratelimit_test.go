package httpclient

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// shortRateLimitWaits makes a test's 429 waits a few milliseconds long.
func shortRateLimitWaits(t *testing.T) {
	t.Helper()
	saved := minRateLimitWait
	minRateLimitWait = 5 * time.Millisecond
	t.Cleanup(func() { minRateLimitWait = saved })
}

// rateLimited answers 429, with retryAfter, to the first limited requests,
// then 200 with the body it received.
func rateLimited(limited int32, retryAfter string) (*httptest.Server, *int32) {
	var calls int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n <= limited {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"Rate limit exceeded. Please try again after some time."}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	})), &calls
}

func TestClientDo_RetriesA429AfterItsRetryAfter(t *testing.T) {
	shortRateLimitWaits(t)
	server, calls := rateLimited(2, "0")
	defer server.Close()
	var waits []time.Duration
	client := NewClient(Config{OnRateLimit: func(wait time.Duration) { waits = append(waits, wait) }})

	req, _ := http.NewRequest(http.MethodPost, server.URL, bytes.NewReader([]byte(`{"scan":"x"}`)))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != `{"scan":"x"}` {
		t.Errorf("answer %d %q, want 200 with the request's body sent again", resp.StatusCode, body)
	}
	if *calls != 3 || len(waits) != 2 {
		t.Errorf("%d calls and %d waits, want 3 and 2", *calls, len(waits))
	}
}

func TestClientDo_GivesUpOnA429AfterItsRetries(t *testing.T) {
	shortRateLimitWaits(t)
	server, calls := rateLimited(100, "0")
	defer server.Close()
	client := NewClient(Config{})

	req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	if resp.StatusCode != http.StatusTooManyRequests || *calls != maxRateLimitRetries+1 {
		t.Errorf("answer %d after %d calls, want the last 429 after %d", resp.StatusCode, *calls, maxRateLimitRetries+1)
	}
}

func TestClientDo_DoesNotRetryA429WhenRetriesAreOff(t *testing.T) {
	server, calls := rateLimited(1, "0")
	defer server.Close()
	client := NewClient(Config{DisableRetry: true})

	req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	if resp.StatusCode != http.StatusTooManyRequests || *calls != 1 {
		t.Errorf("answer %d after %d calls, want the 429 at once", resp.StatusCode, *calls)
	}
}

func TestClientDo_DoesNotRetryA429ItCannotSendAgain(t *testing.T) {
	shortRateLimitWaits(t)
	server, calls := rateLimited(1, "0")
	defer server.Close()
	client := NewClient(Config{})

	req, _ := http.NewRequest(http.MethodPost, server.URL, io.NopCloser(bytes.NewReader([]byte("x"))))
	req.GetBody = nil
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	if resp.StatusCode != http.StatusTooManyRequests || *calls != 1 {
		t.Errorf("answer %d after %d calls, want the 429 at once", resp.StatusCode, *calls)
	}
}

func TestClientDo_StopsWaitingOutA429WhenTheContextEnds(t *testing.T) {
	server, _ := rateLimited(100, "30")
	defer server.Close()
	client := NewClient(Config{})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	start := time.Now()
	_, err := client.Do(req)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("err %v after %s, want the context's error at once", err, time.Since(start))
	}
}

func TestClientDo_TellsFailedNothingOfA429(t *testing.T) {
	shortRateLimitWaits(t)
	server, _ := rateLimited(1, "0")
	defer server.Close()
	client := NewClient(Config{})
	told := 0

	req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
	resp, err := client.DoObserved(req, func(error) { told++ })
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	if told != 0 {
		t.Errorf("failed was told %d times, want none: a 429 changed nothing on the server", told)
	}
}

func TestRateLimitWait(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		header string
		want   time.Duration
	}{
		{"7", 7 * time.Second},
		{" 12 ", 12 * time.Second},
		{"", defaultRateLimitWait},
		{"soon", defaultRateLimitWait},
		{"0", minRateLimitWait},
		{"-3", minRateLimitWait},
		{"600", maxRateLimitWait},
		{"99999999999999999999", defaultRateLimitWait},
		{"9223372036", maxRateLimitWait},
		{now.Add(20 * time.Second).Format(http.TimeFormat), 20 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), minRateLimitWait},
	} {
		if got := rateLimitWait(tt.header, now); got != tt.want {
			t.Errorf("rateLimitWait(%q) = %s, want %s", tt.header, got, tt.want)
		}
	}
}
