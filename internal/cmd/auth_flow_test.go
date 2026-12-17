package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
	"github.com/ArmisSecurity/armis-cli/internal/progress"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
	"github.com/spf13/cobra"
)

// tenant7 is the tenant ID used across the login-flow tests.
const tenant7 = "tenant-7"

// deviceJWT builds an unsigned access token with the device-flow claims.
func deviceJWT(tenant, sub, role string, exp int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"tenant_id": tenant, "sub": sub, "role": role,
		"iss": "https://moose.armis.com", "exp": exp,
	})
	return header + "." + base64.RawURLEncoding.EncodeToString(claims) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("sig"))
}

// setupAuthTest isolates global state: it points ARMIS_API_URL at the mock
// server, redirects HOME to a temp dir so the token store writes there instead
// of the real ~/.armis, and clears credential globals. The browser opener is
// stubbed once in TestMain. Everything is restored via t.Cleanup / t.Setenv.
func setupAuthTest(t *testing.T, serverURL string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir()) // token store resolves ~/.armis from HOME

	origGlobals := struct{ clientID, clientSecret, token, tenantID string }{
		clientID, clientSecret, token, tenantID,
	}
	t.Cleanup(func() {
		clientID = origGlobals.clientID
		clientSecret = origGlobals.clientSecret
		token = origGlobals.token
		tenantID = origGlobals.tenantID
		credFlagsExplicit = false
		noProgress = false
		loginClientID = auth.DefaultDeviceClientID
		logoutAll = false
	})
	clientID, clientSecret, token, tenantID = "", "", "", ""
	credFlagsExplicit = false
	noProgress = true
	loginClientID = auth.DefaultDeviceClientID

	t.Setenv("ARMIS_API_URL", serverURL)
	// auth login refuses a browser sign-in in CI, and CI runs these tests.
	for _, k := range progress.CIEnvVars() {
		t.Setenv(k, "")
	}
}

func newCmdWithCtx() *cobra.Command {
	c := &cobra.Command{}
	c.SetContext(context.Background())
	return c
}

func TestAuthLoginStoresTokens(t *testing.T) {
	jwt := deviceJWT(tenant7, "alice@example.com", "admin", time.Now().Add(time.Hour).Unix())
	var mu sync.Mutex
	tokenCalls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth2/device":
			_ = r.ParseForm() //nolint:gosec // G120: test server; request body is a tiny fixed form
			if r.Form.Get("tenant_id") != tenant7 {
				t.Errorf("device request tenant_id = %q, want %s", r.Form.Get("tenant_id"), tenant7)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dev-code",
				"user_code":                 "WDJB-MJHT",
				"verification_uri":          "https://moose.armis.com/oauth2/device/verify",
				"verification_uri_complete": "https://moose.armis.com/oauth2/device/verify?user_code=WDJB-MJHT",
				"expires_in":                900,
				"interval":                  1,
			})
		case "/oauth2/token":
			mu.Lock()
			tokenCalls++
			n := tokenCalls
			mu.Unlock()
			if n < 2 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": jwt, "token_type": "Bearer",
				"expires_in": 3600, "refresh_token": "refresh-7",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	setupAuthTest(t, srv.URL)
	tenantID = tenant7 // device authorization requires a tenant

	if err := runAuthLogin(newCmdWithCtx(), nil); err != nil {
		t.Fatalf("runAuthLogin: %v", err)
	}

	stored, err := auth.NewTokenStore().Load(srv.URL)
	if err != nil || stored == nil {
		t.Fatalf("expected stored token, err=%v stored=%v", err, stored)
	}
	if stored.RefreshToken != "refresh-7" || stored.TenantID != tenant7 {
		t.Errorf("unexpected stored token: %+v", stored)
	}
	if stored.Subject != "alice@example.com" {
		t.Errorf("subject = %q", stored.Subject)
	}
}

// In CI, auth login fails at once rather than start a browser sign-in that
// nobody would complete, and says what to set instead.
func TestAuthLoginInCIRefusesTheBrowserSignIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s: CI must not start a sign-in", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	setupAuthTest(t, srv.URL)
	tenantID = tenant7
	t.Setenv("GITHUB_ACTIONS", "true")

	err := runAuthLogin(newCmdWithCtx(), nil)
	if err == nil || !strings.Contains(err.Error(), "set ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET") ||
		!strings.Contains(err.Error(), "GITHUB_ACTIONS") {
		t.Fatalf("err = %v, want the CI guidance", err)
	}
}

// Client credentials need no login: auth login checks them, as auth whoami
// does, given on its flags or found in a CI job's environment.
func TestAuthLoginChecksClientCredentials(t *testing.T) {
	mockJWT := createMockJWT("customer-123", time.Now().Add(time.Hour).Unix())
	var tokenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/token" {
			t.Errorf("unexpected request %s: client credentials start no browser sign-in", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": mockJWT})
	}))
	defer srv.Close()
	const testClientSecret = "test-client-secret" // armis:ignore cwe:798 reason:a made-up value for the local test server, not a credential

	t.Run("on the command line", func(t *testing.T) {
		setupAuthTest(t, srv.URL)
		cmd := newCmdWithCtx()
		cmd.Flags().StringVar(&loginClientID, "client-id", auth.DefaultDeviceClientID, "")
		cmd.Flags().StringVar(&clientSecret, "client-secret", "", "")
		if err := cmd.Flags().Set("client-id", "ci-client"); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Flags().Set("client-secret", testClientSecret); err != nil {
			t.Fatal(err)
		}
		before := tokenCalls.Load()
		var err error
		stderr := testutil.CaptureStderr(t, func() { err = runAuthLogin(cmd, nil) })
		if err != nil || tokenCalls.Load() == before {
			t.Fatalf("err = %v, token calls %d: want the credentials checked", err, tokenCalls.Load()-before)
		}
		if !strings.Contains(stderr, "Client credentials are valid") || !strings.Contains(stderr, "customer-123") {
			t.Errorf("stderr:\n%s", stderr)
		}
	})

	t.Run("in a CI job's environment", func(t *testing.T) {
		setupAuthTest(t, srv.URL)
		t.Setenv("GITHUB_ACTIONS", "true")
		// As the root command reads them from ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET.
		clientID, clientSecret = "ci-client", testClientSecret
		before := tokenCalls.Load()
		var err error
		testutil.CaptureStderr(t, func() { err = runAuthLogin(newCmdWithCtx(), nil) })
		if err != nil || tokenCalls.Load() == before {
			t.Fatalf("err = %v: want the credentials checked, not a browser sign-in", err)
		}
	})

	t.Run("a secret without an ID", func(t *testing.T) {
		setupAuthTest(t, srv.URL)
		t.Setenv("GITHUB_ACTIONS", "true")
		clientSecret = testClientSecret
		if err := runAuthLogin(newCmdWithCtx(), nil); err == nil || !strings.Contains(err.Error(), "both a client ID and a secret") {
			t.Errorf("err = %v", err)
		}
	})
}

func TestAuthLoginRequiresTenant(t *testing.T) {
	setupAuthTest(t, "https://moose.armis.com")
	tenantID = "" // no --tenant-id / ARMIS_TENANT_ID

	err := runAuthLogin(newCmdWithCtx(), nil)
	if err == nil {
		t.Fatal("expected error when tenant ID is missing")
	}
	if !strings.Contains(err.Error(), "tenant ID required") {
		t.Errorf("error %q should mention 'tenant ID required'", err.Error())
	}
}

func TestAuthWhoamiAfterLogin(t *testing.T) {
	jwt := deviceJWT(tenant7, "alice@example.com", "admin", time.Now().Add(2*time.Hour).Unix())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError) // no refresh expected; token is fresh
	}))
	defer srv.Close()
	setupAuthTest(t, srv.URL)

	// Seed a stored token directly.
	store := auth.NewTokenStore()
	if err := store.Save(srv.URL, &auth.StoredToken{
		AccessToken: jwt, RefreshToken: "r", ExpiresAt: time.Now().Add(2 * time.Hour),
		TenantID: tenant7, Subject: "alice@example.com", Role: "admin",
		Issuer: srv.URL, ClientID: "armis-cli",
	}); err != nil {
		t.Fatal(err)
	}

	if err := runAuthWhoami(newCmdWithCtx(), nil); err != nil {
		t.Fatalf("runAuthWhoami: %v", err)
	}
}

func TestAuthLogout(t *testing.T) {
	const env = "https://moose.armis.com"
	setupAuthTest(t, env)
	store := auth.NewTokenStore()
	if err := store.Save(env, &auth.StoredToken{AccessToken: "a", RefreshToken: "r", TenantID: "t"}); err != nil {
		t.Fatal(err)
	}

	if err := runAuthLogout(newCmdWithCtx(), nil); err != nil {
		t.Fatalf("runAuthLogout: %v", err)
	}
	got, _ := store.Load(env)
	if got != nil {
		t.Errorf("expected token cleared, got %+v", got)
	}

	// Idempotent: logging out again is not an error.
	if err := runAuthLogout(newCmdWithCtx(), nil); err != nil {
		t.Errorf("second logout errored: %v", err)
	}
}

// TestAuthLogoutScoping: a plain logout removes only the current environment's
// token; --all removes them all.
func TestAuthLogoutScoping(t *testing.T) {
	const curEnv = "https://moose.armis.com"
	const otherEnv = "http://localhost:8001"
	setupAuthTest(t, curEnv) // current env resolves to curEnv via ARMIS_API_URL

	store := auth.NewTokenStore()
	for _, e := range []string{curEnv, otherEnv} {
		if err := store.Save(e, &auth.StoredToken{AccessToken: "a", RefreshToken: "r", TenantID: "t"}); err != nil {
			t.Fatal(err)
		}
	}

	// Plain logout clears only curEnv.
	logoutAll = false
	if err := runAuthLogout(newCmdWithCtx(), nil); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if got, _ := store.Load(curEnv); got != nil {
		t.Error("current env token should be cleared")
	}
	if got, _ := store.Load(otherEnv); got == nil {
		t.Error("other env token should survive a scoped logout")
	}

	// --all clears everything.
	logoutAll = true
	if err := runAuthLogout(newCmdWithCtx(), nil); err != nil {
		t.Fatalf("logout --all: %v", err)
	}
	if got, _ := store.Load(otherEnv); got != nil {
		t.Error("--all should clear remaining tokens")
	}
}

// TestStoredTokenTakesPrecedence verifies the resolution order: a stored SSO
// token is used over env-var client credentials when no credential flags are set.
func TestStoredTokenTakesPrecedence(t *testing.T) {
	jwt := deviceJWT(tenant7, "alice@example.com", "admin", time.Now().Add(time.Hour).Unix())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	setupAuthTest(t, srv.URL)

	store := auth.NewTokenStore()
	if err := store.Save(srv.URL, &auth.StoredToken{
		AccessToken: jwt, RefreshToken: "r", ExpiresAt: time.Now().Add(time.Hour),
		TenantID: tenant7, Subject: "alice@example.com", Issuer: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}

	// Env client credentials are present but should be ignored in favor of SSO.
	clientID = "env-client"
	clientSecret = "env-secret"

	provider, err := getAuthProvider(context.Background())
	if err != nil {
		t.Fatalf("getAuthProvider: %v", err)
	}
	if provider.AuthMethod() != auth.AuthMethodSSO {
		t.Errorf("AuthMethod = %q, want sso", provider.AuthMethod())
	}
}

func TestNoCredentialsErrorMentionsLogin(t *testing.T) {
	setupAuthTest(t, "https://moose.armis.com")
	// No stored token, no credentials.
	_, err := getAuthProvider(context.Background())
	if err == nil {
		t.Fatal("expected error with no credentials")
	}
	if !strings.Contains(err.Error(), "auth login") {
		t.Errorf("error %q should mention 'auth login'", err.Error())
	}
}

// TestShouldAutoLoginSSO pins the gating rules: SSO auto-login fires only when
// ARMIS_DEFAULT_AUTH_METHOD=SSO and no other credential is configured.
func TestShouldAutoLoginSSO(t *testing.T) {
	tests := []struct {
		name     string
		env      string
		clientID string
		token    string
		explicit bool
		want     bool
	}{
		{name: "unset", env: "", want: false},
		{name: "sso, no creds", env: "SSO", want: true},
		{name: "sso lowercase", env: "sso", want: true},
		{name: "other value", env: "client-credentials", want: false},
		{name: "sso but client creds present", env: "sso", clientID: "id", want: false},
		{name: "sso but legacy token present", env: "sso", token: "tok", want: false},
		{name: "sso but explicit cred flags", env: "sso", explicit: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupAuthTest(t, "https://moose.armis.com")
			t.Setenv("ARMIS_DEFAULT_AUTH_METHOD", tt.env)
			clientID = tt.clientID
			token = tt.token
			credFlagsExplicit = tt.explicit

			if got := shouldAutoLoginSSO(); got != tt.want {
				t.Errorf("shouldAutoLoginSSO() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestAutoLoginSSOTriggersDeviceFlow verifies that, with ARMIS_DEFAULT_AUTH_METHOD=SSO
// and no stored token or credentials, getAuthProvider runs the device flow,
// persists the token, and returns an SSO-backed provider.
func TestAutoLoginSSOTriggersDeviceFlow(t *testing.T) {
	jwt := deviceJWT(tenant7, "alice@example.com", "admin", time.Now().Add(time.Hour).Unix())
	var mu sync.Mutex
	tokenCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth2/device":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dev-code",
				"user_code":                 "WDJB-MJHT",
				"verification_uri":          "https://moose.armis.com/oauth2/device/verify",
				"verification_uri_complete": "https://moose.armis.com/oauth2/device/verify?user_code=WDJB-MJHT",
				"expires_in":                900,
				"interval":                  1,
			})
		case "/oauth2/token":
			mu.Lock()
			tokenCalls++
			n := tokenCalls
			mu.Unlock()
			if n < 2 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": jwt, "token_type": "Bearer",
				"expires_in": 3600, "refresh_token": "refresh-7",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	setupAuthTest(t, srv.URL)
	t.Setenv("ARMIS_DEFAULT_AUTH_METHOD", "SSO")
	tenantID = tenant7 // device authorization requires a tenant

	provider, err := getAuthProvider(context.Background())
	if err != nil {
		t.Fatalf("getAuthProvider with SSO auto-login: %v", err)
	}
	if provider.AuthMethod() != auth.AuthMethodSSO {
		t.Errorf("AuthMethod = %q, want sso", provider.AuthMethod())
	}
	if stored, _ := auth.NewTokenStore().Load(srv.URL); stored == nil || stored.RefreshToken != "refresh-7" {
		t.Errorf("expected auto-login to persist token, got %+v", stored)
	}
}

func TestMain(m *testing.M) {
	// Ensure no test accidentally spawns a real browser: stub the opener to a
	// no-op (success) for the whole cmd test binary.
	auth.SetBrowserOpener(func(string) error { return nil })

	// Clear ambient Armis configuration so a developer's shell (e.g. an exported
	// ARMIS_DEFAULT_AUTH_METHOD=SSO or ARMIS_API_TOKEN for local work) cannot
	// change test outcomes. Tests that need these set them explicitly via
	// t.Setenv. Without this, running the suite from a configured shell/IDE makes
	// credential-resolution tests non-hermetic.
	for _, k := range []string{
		"ARMIS_DEFAULT_AUTH_METHOD",
		"ARMIS_CLIENT_ID",
		"ARMIS_CLIENT_SECRET",
		"ARMIS_API_TOKEN",
		"ARMIS_TENANT_ID",
		"ARMIS_REGION",
		"ARMIS_API_URL",
		"APPSEC_API_URL",
		"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
	} {
		_ = os.Unsetenv(k)
	}

	// install looks up the tenant's region with the credentials it is given;
	// keep that exchange off the network.
	installRegionLookup = func(string, string) (string, error) { return "", errors.New("region lookup disabled in tests") }

	// Also isolate HOME for the whole binary: storedAuthProvider() reads
	// ~/.armis directly (not through an env var above), so a developer who has
	// actually run `armis-cli auth login` on this machine would otherwise leak
	// a real stored SSO session into any test that doesn't override HOME itself.
	tmpHome, err := os.MkdirTemp("", "armis-cli-test-home")
	if err != nil {
		fmt.Fprintln(os.Stderr, "TestMain: failed to create isolated HOME:", err)
		os.Exit(1)
	}
	_ = os.Setenv("HOME", tmpHome)

	code := m.Run()
	_ = os.RemoveAll(tmpHome)
	os.Exit(code)
}
