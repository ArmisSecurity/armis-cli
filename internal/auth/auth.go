// Package auth provides authentication for the Armis API.
// It supports both JWT authentication (using client credentials)
// and legacy Basic authentication (using static tokens).
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// AuthConfig contains configuration for authentication.
type AuthConfig struct {
	// JWT auth credentials
	ClientID     string
	ClientSecret string //nolint:gosec // G117: This is a config field name, not a secret value
	BaseURL      string // Moose API base URL (dev or prod)
	Region       string // Optional region override - bypasses auto-discovery if set

	// Legacy Basic auth
	Token    string
	TenantID string

	// Debug mode for verbose logging
	Debug bool
}

// JWTCredentials contains the JWT token and extracted claims.
type JWTCredentials struct {
	Token     string
	TenantID  string // Extracted from customer_id claim
	ExpiresAt time.Time
	Region    string // Deployment region (e.g., "us1", "eu1", "au1")
}

// AuthProvider manages authentication tokens with automatic refresh.
// It supports three modes:
//   - SSO / device flow (OAuth2): tokens obtained via `armis-cli auth login`,
//     persisted in the token store, refreshed via the refresh-token grant.
//   - JWT client credentials: client_id/client_secret exchanged for a JWT.
//   - Legacy Basic auth: a static --token.
//
// For JWT and SSO auth, tokens are automatically refreshed when within 5 minutes
// of expiry.
type AuthProvider struct {
	config       AuthConfig
	credentials  *JWTCredentials
	authClient   *AuthClient
	mu           sync.RWMutex
	isLegacy     bool   // true if using Basic auth (--token)
	cachedRegion string // memoized region from disk cache (loaded once)
	regionLoaded bool   // true if cachedRegion has been loaded from disk

	// SSO / device-flow mode (mutually exclusive with isLegacy and JWT mode).
	isOAuth      bool
	stored       *StoredToken
	deviceClient *DeviceClient
	tokenStore   *TokenStore
	env          string // environment key (API base URL) the token is stored under
}

// ErrAuthenticationRequired is returned by NewAuthProvider when no credentials
// are configured, letting callers detect the case with errors.Is.
var ErrAuthenticationRequired = errors.New("authentication required")

// AuthMethod identifies which credential path the provider is using, for display
// by `armis-cli auth whoami`.
type AuthMethod string

const (
	// AuthMethodSSO is the browser-based device-flow (OAuth2) login.
	AuthMethodSSO AuthMethod = "sso"
	// AuthMethodClientCredentials is the client_id/client_secret JWT exchange.
	AuthMethodClientCredentials AuthMethod = "client-credentials"
	// AuthMethodBasic is the legacy static-token Basic auth.
	AuthMethodBasic AuthMethod = "basic"
)

// NewProviderFromStored builds an AuthProvider backed by an existing device-flow
// token for the given environment (API base URL). The provider transparently
// refreshes the access token via the refresh token when it nears expiry,
// persisting the rotated pair back to the store under that same environment.
func NewProviderFromStored(store *TokenStore, deviceClient *DeviceClient, env string, stored *StoredToken) (*AuthProvider, error) {
	if store == nil || deviceClient == nil || stored == nil {
		return nil, fmt.Errorf("token store, device client, and stored token are required")
	}
	if env == "" {
		return nil, fmt.Errorf("env is required")
	}
	return &AuthProvider{
		isOAuth:      true,
		stored:       stored,
		deviceClient: deviceClient,
		tokenStore:   store,
		env:          env,
	}, nil
}

// AuthMethod returns the credential path in use.
func (p *AuthProvider) AuthMethod() AuthMethod {
	switch {
	case p.isOAuth:
		return AuthMethodSSO
	case p.isLegacy:
		return AuthMethodBasic
	default:
		return AuthMethodClientCredentials
	}
}

// Identity returns the subject (user/service identifier) for the current
// session. It is populated for SSO auth and empty otherwise.
func (p *AuthProvider) Identity() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.isOAuth && p.stored != nil {
		return p.stored.Subject
	}
	return ""
}

// Expiry returns the access-token expiry for SSO/JWT auth, or the zero time when
// not applicable (Basic auth).
func (p *AuthProvider) Expiry() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.isOAuth && p.stored != nil {
		return p.stored.ExpiresAt
	}
	if p.credentials != nil {
		return p.credentials.ExpiresAt
	}
	return time.Time{}
}

// NewAuthProvider creates an AuthProvider from configuration.
// If ClientID and ClientSecret are set, uses JWT auth with the specified base URL.
// Otherwise falls back to legacy Basic auth with Token.
func NewAuthProvider(config AuthConfig) (*AuthProvider, error) {
	return NewAuthProviderWithContext(context.Background(), config)
}

// NewAuthProviderWithContext creates an AuthProvider from configuration,
// using ctx for the initial JWT token exchange so callers can bound or
// cancel it. Otherwise behaves like NewAuthProvider.
func NewAuthProviderWithContext(ctx context.Context, config AuthConfig) (*AuthProvider, error) {
	p := &AuthProvider{
		config: config,
	}

	// Validate that client credentials are either both provided or both empty
	// to prevent silent fallback to Basic auth when JWT is partially configured
	hasClientID := config.ClientID != ""
	hasClientSecret := config.ClientSecret != ""
	if hasClientID != hasClientSecret {
		return nil, fmt.Errorf("both --client-id and --client-secret must be provided for JWT authentication")
	}

	// Determine auth mode: JWT credentials take priority
	if config.ClientID != "" && config.ClientSecret != "" {
		// JWT auth via moose
		p.isLegacy = false
		if config.BaseURL == "" {
			return nil, fmt.Errorf("base URL is required for JWT authentication")
		}
		authClient, err := NewAuthClient(config.BaseURL, config.Debug)
		if err != nil {
			return nil, fmt.Errorf("failed to create auth client: %w", err)
		}
		p.authClient = authClient

		if err := p.exchangeCredentials(ctx); err != nil {
			return nil, fmt.Errorf("failed to authenticate: %w", err)
		}
	} else if config.Token != "" {
		// Legacy Basic auth
		p.isLegacy = true
		if config.TenantID == "" {
			return nil, fmt.Errorf("tenant ID required: use --tenant-id flag or ARMIS_TENANT_ID environment variable")
		}
	} else {
		return nil, fmt.Errorf("%w: set ARMIS_CLIENT_ID / ARMIS_CLIENT_SECRET "+
			"(or use --client-id / --client-secret) for JWT auth, or ARMIS_API_TOKEN (--token) for legacy auth", ErrAuthenticationRequired)
	}

	return p, nil
}

// GetAuthorizationHeader returns the Authorization header value.
// For JWT auth: "Bearer <token>" per RFC 6750
// For Basic auth: "Basic <token>" per RFC 7617
func (p *AuthProvider) GetAuthorizationHeader(ctx context.Context) (string, error) {
	if p.isLegacy {
		// #nosec G101 -- Basic auth scheme requires token in header per RFC 7617
		return "Basic " + p.config.Token, nil
	}

	if p.isOAuth {
		if err := p.refreshOAuthIfNeeded(ctx); err != nil {
			return "", err
		}
		p.mu.RLock()
		defer p.mu.RUnlock()
		return "Bearer " + p.stored.AccessToken, nil
	}

	// Refresh JWT if needed
	if err := p.refreshIfNeeded(ctx); err != nil {
		return "", fmt.Errorf("failed to refresh token: %w", err)
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	// Bearer token per RFC 6750
	return "Bearer " + p.credentials.Token, nil
}

// GetTenantID returns the tenant ID for API requests.
// For JWT auth: extracted from customer_id claim
// For Basic auth: from config
func (p *AuthProvider) GetTenantID(ctx context.Context) (string, error) {
	if p.isLegacy {
		return p.config.TenantID, nil
	}

	if p.isOAuth {
		if err := p.refreshOAuthIfNeeded(ctx); err != nil {
			return "", err
		}
		p.mu.RLock()
		defer p.mu.RUnlock()
		return p.stored.TenantID, nil
	}

	if err := p.refreshIfNeeded(ctx); err != nil {
		return "", fmt.Errorf("failed to refresh token: %w", err)
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.credentials.TenantID, nil
}

// GetRegion returns the deployment region from the JWT token.
// For JWT auth: extracted from region claim (may be empty for older tokens)
// For Basic auth: returns empty string (no region available)
func (p *AuthProvider) GetRegion(ctx context.Context) (string, error) {
	if p.isLegacy {
		return "", nil // Legacy auth doesn't have region
	}

	if p.isOAuth {
		if err := p.refreshOAuthIfNeeded(ctx); err != nil {
			return "", err
		}
		p.mu.RLock()
		defer p.mu.RUnlock()
		return p.stored.Region, nil
	}

	if err := p.refreshIfNeeded(ctx); err != nil {
		return "", fmt.Errorf("failed to refresh token: %w", err)
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.credentials.Region, nil
}

// IsLegacy returns true if using legacy Basic auth.
func (p *AuthProvider) IsLegacy() bool {
	return p.isLegacy
}

// GetRawToken returns the raw JWT token (for JWT auth) or the raw token (for Basic auth).
// This is useful for displaying tokens to users or passing to external tools.
// Unlike GetAuthorizationHeader, this never includes prefixes like "Basic ".
//
// SECURITY NOTE: Exposing raw tokens is intentional here - this method exists
// specifically for the `auth` command to output tokens for piping to other tools.
// The token is only printed to stdout when explicitly requested by the user.
//
// #nosec G101 -- Intentional credential exposure for CLI output
func (p *AuthProvider) GetRawToken(ctx context.Context) (string, error) {
	// armis:ignore cwe:522 reason:returning token to caller is the API contract; token is used for authenticated API calls
	if p.isLegacy {
		// armis:ignore cwe:522 reason:returning token to caller is the API contract; token is used for authenticated API calls
		return p.config.Token, nil
	}

	if p.isOAuth {
		if err := p.refreshOAuthIfNeeded(ctx); err != nil {
			return "", err
		}
		p.mu.RLock()
		defer p.mu.RUnlock()
		// armis:ignore cwe:522 reason:returning token to caller is the API contract; token is used for authenticated API calls
		return p.stored.AccessToken, nil
	}

	// Refresh JWT if needed
	if err := p.refreshIfNeeded(ctx); err != nil {
		return "", fmt.Errorf("failed to refresh token: %w", err)
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	// armis:ignore cwe:522 reason:returning token to caller is the API contract; token is used for authenticated API calls
	return p.credentials.Token, nil
}

// exchangeCredentials exchanges client credentials for a JWT token.
// Uses double-checked locking to prevent thundering herd of concurrent refreshes.
// Leverages region caching to avoid auto-discovery overhead on subsequent requests.
//
// Region selection priority:
//  1. --region flag (config.Region) - explicit override, bypasses cache and discovery
//  2. Cached region - from previous successful auth for this client_id
//  3. Auto-discovery - server tries regions until one succeeds
//
// Retry behavior: If auth fails with a cached region hint (not explicit --region),
// the cache is cleared and auth is retried without the hint. This handles stale
// cache gracefully without requiring user to re-run the command.
func (p *AuthProvider) exchangeCredentials(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Double-check: another goroutine may have refreshed while we waited for the lock
	if p.credentials != nil && time.Until(p.credentials.ExpiresAt) >= 5*time.Minute {
		return nil
	}

	// Load cached region once per process (memoize to avoid repeated disk I/O)
	if !p.regionLoaded {
		if region, ok := loadCachedRegion(p.config.ClientID); ok {
			p.cachedRegion = region
		}
		p.regionLoaded = true
	}

	// Determine region hint - explicit flag takes priority over cache
	var regionHint *string
	var usingCachedHint bool
	if p.config.Region != "" {
		// Explicit --region flag - don't retry on failure (user error)
		regionHint = &p.config.Region
	} else if p.cachedRegion != "" {
		// Cached region - will retry without hint on failure
		regionHint = &p.cachedRegion
		usingCachedHint = true
	}

	result, err := p.authClient.Authenticate(ctx, p.config.ClientID, p.config.ClientSecret, regionHint)
	if err != nil {
		// If auth failed with a cached region hint, retry only for region-specific rejections.
		// Skip retry for: transport errors (not *AuthError), 401 (bad credentials).
		// This avoids double requests on network failures and prevents wiping correct cache entries.
		var authErr *AuthError
		if usingCachedHint && errors.As(err, &authErr) && authErr.StatusCode != http.StatusUnauthorized {
			clearCachedRegion()
			p.cachedRegion = ""
			// Retry without region hint - let server auto-discover
			result, err = p.authClient.Authenticate(ctx, p.config.ClientID, p.config.ClientSecret, nil)
			if err != nil {
				return err
			}
		} else {
			return err
		}
	}

	// Cache the discovered region for future requests (skip if unchanged)
	if result.Region != "" && result.Region != p.cachedRegion {
		saveCachedRegion(p.config.ClientID, result.Region)
		p.cachedRegion = result.Region
	}

	// Parse JWT to extract claims
	claims, err := parseJWTClaims(result.Token)
	if err != nil {
		return fmt.Errorf("failed to parse JWT: %w", err)
	}

	// Resolve the deployment region for data-plane routing. The JWT region claim
	// is the primary signal, but it is optional (older tokens omit it). When it is
	// absent, fall back to the region the auth service discovered — by this point
	// p.cachedRegion holds either the value just returned in the response body or
	// the previously cached value for this client_id. This keeps GetRegion (and
	// thus automatic data-plane routing) working whichever signal the server sends.
	resolvedRegion := claims.Region
	if resolvedRegion == "" {
		resolvedRegion = p.cachedRegion
	}

	// Warm the on-disk cache from the resolved region too. The block above only
	// caches result.Region (the response body); since the JWT claim is the
	// primary signal, a server that reports the region only in the token would
	// otherwise leave the cache cold and force region re-discovery on every
	// refresh. Persisting resolvedRegion keeps the next token exchange's region
	// hint warm whichever signal the server uses. (skip if unchanged)
	if resolvedRegion != "" && resolvedRegion != p.cachedRegion {
		saveCachedRegion(p.config.ClientID, resolvedRegion)
		p.cachedRegion = resolvedRegion
	}

	p.credentials = &JWTCredentials{
		Token:     result.Token,
		TenantID:  claims.CustomerID,
		ExpiresAt: claims.ExpiresAt,
		Region:    resolvedRegion,
	}

	return nil
}

// refreshIfNeeded refreshes the token if within 5 minutes of expiry.
func (p *AuthProvider) refreshIfNeeded(ctx context.Context) error {
	p.mu.RLock()
	needsRefresh := p.credentials == nil ||
		time.Until(p.credentials.ExpiresAt) < 5*time.Minute
	p.mu.RUnlock()

	if !needsRefresh {
		return nil
	}

	return p.exchangeCredentials(ctx)
}

// refreshOAuthIfNeeded refreshes the device-flow access token via the refresh
// token when it is within 5 minutes of expiry, persisting the rotated pair back
// to the token store. Uses double-checked locking to avoid concurrent refreshes.
func (p *AuthProvider) refreshOAuthIfNeeded(ctx context.Context) error {
	p.mu.RLock()
	needsRefresh := p.stored == nil ||
		time.Until(p.stored.ExpiresAt) < 5*time.Minute
	p.mu.RUnlock()
	if !needsRefresh {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	// Double-check: another goroutine may have refreshed while we waited.
	if p.stored != nil && time.Until(p.stored.ExpiresAt) >= 5*time.Minute {
		return nil
	}
	if p.stored == nil || p.stored.RefreshToken == "" {
		return fmt.Errorf("your session has expired; run 'armis-cli auth login' to sign in again")
	}

	refreshed, err := p.deviceClient.Refresh(ctx, p.stored.RefreshToken, p.stored.ClientID)
	if err != nil {
		var oerr *OAuthError
		if asOAuthError(err, &oerr) && (oerr.Code == errInvalidGrant || oerr.Code == errExpiredToken) {
			return fmt.Errorf("your session has expired; run 'armis-cli auth login' to sign in again")
		}
		return fmt.Errorf("failed to refresh session: %w", err)
	}

	// Carry forward identity fields the refresh response may not echo.
	if refreshed.TenantID == "" {
		refreshed.TenantID = p.stored.TenantID
	}
	if refreshed.Subject == "" {
		refreshed.Subject = p.stored.Subject
	}
	if refreshed.Role == "" {
		refreshed.Role = p.stored.Role
	}
	if refreshed.Region == "" {
		refreshed.Region = p.stored.Region
	}
	if refreshed.ClientID == "" {
		refreshed.ClientID = p.stored.ClientID
	}

	p.stored = refreshed
	if err := p.tokenStore.Save(p.env, refreshed); err != nil {
		// Non-fatal: the in-memory token is valid for this process even if we
		// could not persist it. A later invocation will refresh again.
		if p.config.Debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] failed to persist refreshed token: %v\n", err)
		}
	}
	return nil
}

// jwtClaims represents the relevant claims from a JWT.
type jwtClaims struct {
	CustomerID string // maps to tenant_id
	ExpiresAt  time.Time
	Region     string // deployment region (optional)
}

// TokenIssuedAt returns a JWT's iat claim, or the zero time when token is not
// a JWT or has no iat.
func TokenIssuedAt(token string) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	// armis:ignore cwe:287 cwe:327 reason:only reads the issue time to order local sessions; no auth decision rests on it
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var data struct {
		Iat float64 `json:"iat"`
	}
	if json.Unmarshal(payload, &data) != nil || data.Iat <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(data.Iat), 0)
}

// parseJWTClaims extracts claims from a JWT without signature verification.
// The JWT format is: header.payload.signature (base64url encoded)
// We only need to decode the payload to extract customer_id and exp.
//
// SECURITY NOTE: Signature verification is intentionally omitted because:
// 1. The CLI obtained this token directly from the auth service via HTTPS
// 2. The backend validates the signature server-side for all API requests
// 3. This function only extracts claims for local caching/refresh logic
//
// armis:ignore cwe:287 reason:JWT signature verification delegated to server; CLI only extracts claims for caching
// armis:ignore cwe:327 reason:no cryptographic operations; base64-decodes JWT payload for claim extraction only
// #nosec G104 -- JWT signature verification delegated to backend
func parseJWTClaims(token string) (*jwtClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format: expected 3 parts, got %d", len(parts))
	}

	// Decode payload (second part) - JWT uses base64url encoding without padding
	// armis:ignore cwe:287 cwe:327 reason:JWT signature verification delegated to server; this call only base64-decodes claims for local caching, no crypto/auth performed here
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	var data struct {
		CustomerID string  `json:"customer_id"`
		Exp        float64 `json:"exp"`    // float64 to handle servers that return fractional timestamps
		Region     string  `json:"region"` // optional deployment region
	}
	if err := json.Unmarshal(payload, &data); err != nil {
		return nil, fmt.Errorf("failed to parse JWT payload: %w", err)
	}

	if data.CustomerID == "" {
		return nil, fmt.Errorf("customer_id claim missing from JWT")
	}
	if data.Exp == 0 {
		return nil, fmt.Errorf("exp claim missing from JWT")
	}

	// Convert float64 to Unix timestamp (truncate sub-second precision)
	expSec := int64(data.Exp)

	return &jwtClaims{
		CustomerID: data.CustomerID,
		ExpiresAt:  time.Unix(expSec, 0),
		Region:     data.Region, // may be empty for backward compatibility
	}, nil
}
