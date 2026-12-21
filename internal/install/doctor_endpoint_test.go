package install

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
)

func TestScannerEndpoint(t *testing.T) {
	for _, tt := range []struct {
		name         string
		env          map[string]string
		shell        map[string]string
		version      string
		wantURL      string
		wantSource   string
		wantIgnored  string
		wantRejected string
		wantFollows  bool
	}{
		{name: "default on 1.4.2 stays on the primary host", version: "1.4.2", wantURL: appsecProdURL, wantSource: "default"},
		{name: "default on a later release follows the token", version: "1.5.0", wantURL: appsecProdURL, wantSource: "default", wantFollows: true},
		{name: "APPSEC_API_URL wins", version: "1.5.0",
			env:     map[string]string{envAppsecAPI: "https://eu.moose.armis.com/api/v1", envRegion: "us1", envAppsecEnv: "dev"},
			wantURL: "https://eu.moose.armis.com/api/v1", wantSource: "APPSEC_API_URL in .env"},
		{name: "APPSEC_API_URL wins over an unknown ARMIS_REGION", version: "1.5.0",
			env:     map[string]string{envAppsecAPI: "https://eu.moose.armis.com/api/v1", envRegion: "eu"},
			wantURL: "https://eu.moose.armis.com/api/v1", wantSource: "APPSEC_API_URL in .env"},
		{name: "APPSEC_ENV=dev wins over ARMIS_REGION", version: "1.5.0",
			env:     map[string]string{envRegion: "eu1", envAppsecEnv: "dev"},
			wantURL: appsecDevURL, wantSource: "APPSEC_ENV in .env"},
		{name: "APPSEC_ENV=dev wins over an unknown ARMIS_REGION", version: "1.5.0",
			env:     map[string]string{envRegion: "eu", envAppsecEnv: "DEV"},
			wantURL: appsecDevURL, wantSource: "APPSEC_ENV in .env"},
		{name: "ARMIS_REGION on a release that reads it", version: "1.5.0",
			env:     map[string]string{envRegion: " EU1 "},
			wantURL: "https://eu.moose.armis.com/api/v1", wantSource: "ARMIS_REGION in .env"},
		{name: "ARMIS_REGION is ignored by 1.4.2", version: "1.4.2",
			env:     map[string]string{envRegion: "eu1"},
			wantURL: appsecProdURL, wantSource: "default", wantIgnored: "not read by scanner v1.4.2"},
		{name: "an unknown version is treated as 1.4.2",
			env:     map[string]string{envRegion: "eu1"},
			wantURL: appsecProdURL, wantSource: "default", wantIgnored: "not read"},
		{name: "an unknown ARMIS_REGION is ignored by 1.4.2", version: "1.4.2",
			env:     map[string]string{envRegion: "eu"},
			wantURL: appsecProdURL, wantSource: "default", wantIgnored: "is not a region"},
		{name: "an unknown ARMIS_REGION fails every scan on a later release", version: "1.5.0",
			env:     map[string]string{envRegion: "eu"},
			wantURL: appsecProdURL, wantSource: "ARMIS_REGION in .env",
			wantRejected: "the MCP server rejects ARMIS_REGION=eu; every scan will fail; valid: us1, eu1, au1"},
		{name: "APPSEC_ENV=dev", version: "1.4.2",
			env:     map[string]string{envAppsecEnv: "dev"},
			wantURL: appsecDevURL, wantSource: "APPSEC_ENV in .env"},
		{name: "the shell is the fallback", version: "1.4.2",
			shell:   map[string]string{envAppsecAPI: "https://eu.moose.armis.com/api/v1"},
			wantURL: "https://eu.moose.armis.com/api/v1", wantSource: "APPSEC_API_URL in this shell only"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, k := range []string{envAppsecAPI, envRegion, envAppsecEnv} {
				t.Setenv(k, tt.shell[k])
			}
			ep := scannerEndpoint(tt.env, tt.version)
			if ep.APIURL != tt.wantURL || ep.Source != tt.wantSource {
				t.Errorf("endpoint = %+v, want %s from %s", ep, tt.wantURL, tt.wantSource)
			}
			if ep.Issuer != APIRoot(tt.wantURL) {
				t.Errorf("issuer = %q", ep.Issuer)
			}
			if (tt.wantIgnored == "") != (ep.Ignored == "") || !strings.Contains(ep.Ignored, tt.wantIgnored) {
				t.Errorf("ignored = %q, want %q", ep.Ignored, tt.wantIgnored)
			}
			if ep.Rejected != tt.wantRejected {
				t.Errorf("rejected = %q, want %q", ep.Rejected, tt.wantRejected)
			}
			if ep.FollowsToken != tt.wantFollows {
				t.Errorf("follows token = %v, want %v", ep.FollowsToken, tt.wantFollows)
			}
		})
	}
}

func TestCheckAuthComparesTheTokenRegion(t *testing.T) {
	const us, eu = "https://moose.armis.com", "https://eu.moose.armis.com"
	creds := map[string]string{"ARMIS_CLIENT_ID": "id", "ARMIS_CLIENT_SECRET": "s"}
	usEndpoint := scannerEndpoint(nil, "1.4.2")
	euEndpoint := scannerEndpoint(map[string]string{envAppsecAPI: eu + "/api/v1"}, "1.4.2")
	devEndpoint := scannerEndpoint(map[string]string{envAppsecEnv: "dev"}, "1.4.2")
	followingEndpoint := scannerEndpoint(nil, "1.5.0")
	pinnedUSEndpoint := scannerEndpoint(map[string]string{envRegion: "us1"}, "1.5.0")

	for _, tt := range []struct {
		name        string
		ep          Endpoint
		tokenRegion string
		want        CheckStatus // "" means no region check
		detail      []string
		wantTarget  string
	}{
		{name: "an EU tenant on the US host fails on 1.4.2", ep: usEndpoint, tokenRegion: "eu1", want: StatusFail,
			detail: []string{"MCP server will call https://moose.armis.com (default)", "your tenant is in eu1"}, wantTarget: us},
		{name: "a US tenant on the EU host fails", ep: euEndpoint, tokenRegion: "us1", want: StatusFail,
			detail: []string{"MCP server will call https://eu.moose.armis.com (APPSEC_API_URL in .env)", "tenant is in us1"}, wantTarget: eu},
		{name: "an EU tenant pinned to us1 fails", ep: pinnedUSEndpoint, tokenRegion: "eu1", want: StatusFail,
			detail: []string{"(ARMIS_REGION in .env)"}, wantTarget: us},
		{name: "an EU tenant on the EU host passes", ep: euEndpoint, tokenRegion: "eu1", want: StatusOK, wantTarget: eu},
		{name: "au1 is served by the primary host", ep: usEndpoint, tokenRegion: "au1", want: StatusOK, wantTarget: us},
		{name: "an unpinned later release follows an EU token", ep: followingEndpoint, tokenRegion: "eu1", want: StatusOK,
			detail: []string{"the MCP follows the token's region (eu1) → https://eu.moose.armis.com"}, wantTarget: eu},
		{name: "an unpinned later release follows a US token", ep: followingEndpoint, tokenRegion: "us1", want: StatusOK,
			detail: []string{"follows the token's region (us1) → https://moose.armis.com"}, wantTarget: us},
		{name: "a token without a region is not compared", ep: usEndpoint, wantTarget: us},
		{name: "an unpinned release keeps its host for a token without a region", ep: followingEndpoint, wantTarget: us},
		{name: "a non-regional host is not compared", ep: devEndpoint, tokenRegion: "eu1", wantTarget: APIRoot(appsecDevURL)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ARMIS_DEFAULT_AUTH_METHOD", "")
			var gotBase string
			d := newDoctorRun(DoctorOptions{Handshake: true, AuthCheck: func(_ context.Context, baseURL, _, _ string) (string, error) {
				gotBase = baseURL
				return tt.tokenRegion, nil
			}})
			target := checkAuth(d, "scanner", creds, tt.ep, "/p/.env")
			if gotBase != tt.ep.Issuer {
				t.Errorf("credentials were checked at %q, want the host the server exchanges them at %q", gotBase, tt.ep.Issuer)
			}
			if target.Issuer != tt.wantTarget || target.APIURL != tt.wantTarget+"/api/v1" {
				t.Errorf("target = %+v, want %s", target, tt.wantTarget)
			}
			checks := checkMap(d.report)
			wantStatus(t, checks, "scanner/authentication", StatusOK)
			c, ok := checks["scanner/region"]
			if tt.want == "" {
				if ok {
					t.Errorf("unexpected region check: %+v", c)
				}
				return
			}
			c = wantStatus(t, checks, "scanner/region", tt.want)
			for _, s := range tt.detail {
				if !strings.Contains(c.Detail, s) {
					t.Errorf("detail %q should contain %q", c.Detail, s)
				}
			}
			if tt.want == StatusFail {
				want := "Set APPSEC_API_URL=" + auth.RegionalBaseURL(tt.tokenRegion) + "/api/v1 in /p/.env"
				if !strings.Contains(c.Remediation, want) {
					t.Errorf("remediation %q should say %q", c.Remediation, want)
				}
			}
		})
	}
}

func TestCheckAuthSkipsARejectedRegion(t *testing.T) {
	called := false
	d := newDoctorRun(DoctorOptions{Handshake: true, AuthCheck: func(context.Context, string, string, string) (string, error) {
		called = true
		return "eu1", nil
	}})
	ep := scannerEndpoint(map[string]string{envRegion: "mars"}, "1.5.0")
	checkAuth(d, "scanner", map[string]string{"ARMIS_CLIENT_ID": "id", "ARMIS_CLIENT_SECRET": "s"}, ep, "/p/.env")
	if called {
		t.Error("the server never exchanges credentials with an unknown ARMIS_REGION, so the doctor shouldn't either")
	}
}

func TestCheckSessionRegion(t *testing.T) {
	const us = "https://moose.armis.com"
	envFile := filepath.Join(t.TempDir(), ".env")
	for _, tt := range []struct {
		name   string
		env    map[string]string
		region string
		want   CheckStatus
	}{
		{name: "an EU login on the US host fails", region: "eu1", want: StatusFail},
		{name: "a US login on the US host passes", region: "us1", want: StatusOK},
		{name: "an SSO opt-in uses the login even with credentials",
			env: map[string]string{"ARMIS_CLIENT_ID": "id", "ARMIS_CLIENT_SECRET": "s", "ARMIS_DEFAULT_AUTH_METHOD": "sso"}, region: "eu1", want: StatusFail},
		{name: "client credentials leave the login alone",
			env: map[string]string{"ARMIS_CLIENT_ID": "id", "ARMIS_CLIENT_SECRET": "s"}, region: "eu1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ARMIS_DEFAULT_AUTH_METHOD", "")
			stubSessions(t, map[string]*auth.StoredToken{us: {Region: tt.region}})
			r := &DoctorReport{}
			checkSessionRegion(r, "scanner", tt.env, scannerEndpoint(tt.env, "1.4.2"), envFile)
			c, ok := checkMap(r)["scanner/region"]
			if tt.want == "" {
				if ok {
					t.Errorf("unexpected region check: %+v", c)
				}
				return
			}
			c = wantStatus(t, checkMap(r), "scanner/region", tt.want)
			if tt.want == StatusFail && !strings.Contains(c.Detail, "tenant is in eu1") {
				t.Errorf("detail = %q", c.Detail)
			}
		})
	}
}

func TestCheckScannerPluginReportsTheEndpoint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ei := NewEditorInstaller()
	writeFakeVenv(t, ei.PluginDir())
	mustWrite(t, filepath.Join(ei.PluginDir(), "server.py"), "# server")
	mustWrite(t, filepath.Join(ei.PluginDir(), ".installed-version"), "1.4.2")
	mustWrite(t, ei.EnvFilePath(), "ARMIS_REGION=eu1\n")
	stubSessions(t, map[string]*auth.StoredToken{"https://eu.moose.armis.com": {Region: "eu1"}})

	d := newDoctorRun(DoctorOptions{})
	checkScannerPlugin(d, ei)
	checks := checkMap(d.report)
	c := wantStatus(t, checks, "scanner/API endpoint", StatusOK)
	if !strings.Contains(c.Detail, appsecProdURL) || !strings.Contains(c.Detail, "ARMIS_REGION=eu1 is not read by scanner v1.4.2") {
		t.Errorf("endpoint detail = %q", c.Detail)
	}
	// 1.4.2 ignores ARMIS_REGION, so it signs in at the US host, where there is no login.
	wantStatus(t, checks, "scanner/credentials", StatusFail)
}

// jwtWith builds an unsigned JWT carrying the claims the token store reads.
func jwtWith(t *testing.T, claims map[string]any) string {
	t.Helper()
	claims["customer_id"], claims["exp"] = "tenant", time.Now().Add(time.Hour).Unix()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
}

func TestChooseSession(t *testing.T) {
	const us, eu = "https://moose.armis.com", "https://eu.moose.armis.com"
	now := time.Now()
	for _, tt := range []struct {
		name     string
		sessions map[string]*auth.StoredToken
		issuers  []string
		want     string
	}{
		{name: "none", issuers: regionalIssuers},
		{name: "only the EU login", sessions: map[string]*auth.StoredToken{eu: {Region: "us1"}}, issuers: regionalIssuers, want: eu},
		{name: "a pinned server ignores the other region's login", sessions: map[string]*auth.StoredToken{eu: {}}, issuers: []string{us}},
		{name: "the login whose stored region its issuer serves",
			sessions: map[string]*auth.StoredToken{us: {Region: "eu1", ExpiresAt: now.Add(time.Hour)}, eu: {Region: "eu1"}},
			issuers:  regionalIssuers, want: eu},
		{name: "the JWT region claim beats the stored region",
			sessions: map[string]*auth.StoredToken{
				us: {Region: "eu1", AccessToken: jwtWith(t, map[string]any{"region": "us1"})},
				eu: {Region: "us1"},
			},
			issuers: regionalIssuers, want: us},
		{name: "both consistent: the most recent iat",
			sessions: map[string]*auth.StoredToken{
				us: {Region: "us1", AccessToken: jwtWith(t, map[string]any{"iat": now.Add(-time.Hour).Unix()})},
				eu: {Region: "eu1", AccessToken: jwtWith(t, map[string]any{"iat": now.Unix()})},
			},
			issuers: regionalIssuers, want: eu},
		{name: "neither consistent: the later expiry without an iat",
			sessions: map[string]*auth.StoredToken{us: {ExpiresAt: now}, eu: {ExpiresAt: now.Add(time.Minute)}},
			issuers:  regionalIssuers, want: eu},
		{name: "a tie goes to the primary issuer",
			sessions: map[string]*auth.StoredToken{us: {}, eu: {}}, issuers: regionalIssuers, want: us},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, tok := chooseSession(tt.sessions, tt.issuers)
			if got != tt.want || (got != "") != (tok != nil) {
				t.Errorf("chooseSession = %q, %v; want %q", got, tok, tt.want)
			}
		})
	}
}

func TestCheckSessionRegionFollowsTheLogin(t *testing.T) {
	const us, eu = "https://moose.armis.com", "https://eu.moose.armis.com"
	envFile := filepath.Join(t.TempDir(), ".env")
	for _, tt := range []struct {
		name       string
		env        map[string]string
		version    string
		sessions   map[string]*auth.StoredToken
		want       CheckStatus
		wantTarget string
	}{
		{name: "an unpinned later release takes the EU login", version: "1.5.0",
			sessions: map[string]*auth.StoredToken{eu: {Region: "eu1"}}, want: StatusOK, wantTarget: eu},
		{name: "an EU token under the US issuer moves scans to the EU", version: "1.5.0",
			sessions: map[string]*auth.StoredToken{us: {Region: "eu1"}}, want: StatusOK, wantTarget: eu},
		{name: "an EU login without a region keeps the login's host", version: "1.5.0",
			sessions: map[string]*auth.StoredToken{eu: {}}, wantTarget: eu},
		{name: "pinned to us1, an EU login is not used", version: "1.5.0", env: map[string]string{envRegion: "us1"},
			sessions: map[string]*auth.StoredToken{eu: {Region: "eu1"}}, wantTarget: us},
		{name: "1.4.2 never looks under the EU issuer", version: "1.4.2",
			sessions: map[string]*auth.StoredToken{eu: {Region: "eu1"}}, wantTarget: us},
		{name: "1.4.2 fails an EU token under the US issuer", version: "1.4.2",
			sessions: map[string]*auth.StoredToken{us: {Region: "eu1"}}, want: StatusFail, wantTarget: us},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ARMIS_DEFAULT_AUTH_METHOD", "")
			for _, k := range []string{envAppsecAPI, envRegion, envAppsecEnv} {
				t.Setenv(k, "")
			}
			stubSessions(t, tt.sessions)
			r := &DoctorReport{}
			ep := scannerEndpoint(tt.env, tt.version)
			target := checkSessionRegion(r, "scanner", tt.env, ep, envFile)
			if target.Issuer != tt.wantTarget || target.APIURL != tt.wantTarget+"/api/v1" {
				t.Errorf("target = %+v, want %s", target, tt.wantTarget)
			}
			c, ok := checkMap(r)["scanner/region"]
			if tt.want == "" {
				if ok {
					t.Errorf("unexpected region check: %+v", c)
				}
				return
			}
			wantStatus(t, checkMap(r), "scanner/region", tt.want)
		})
	}
}

func TestCheckScannerPluginRejectsAnUnknownRegion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ei := NewEditorInstaller()
	writeFakeVenv(t, ei.PluginDir())
	mustWrite(t, filepath.Join(ei.PluginDir(), "server.py"), "# server")
	mustWrite(t, filepath.Join(ei.PluginDir(), ".installed-version"), "1.5.0")
	mustWrite(t, ei.EnvFilePath(), "ARMIS_REGION=Mars\n")
	stubSessions(t, nil)

	d := newDoctorRun(DoctorOptions{})
	checkScannerPlugin(d, ei)
	c := wantStatus(t, checkMap(d.report), "scanner/API endpoint", StatusFail)
	if c.Detail != "the MCP server rejects ARMIS_REGION=Mars; every scan will fail; valid: us1, eu1, au1" {
		t.Errorf("detail = %q", c.Detail)
	}
	if !strings.Contains(c.Remediation, "ARMIS_REGION in .env") {
		t.Errorf("remediation %q should say where ARMIS_REGION is set", c.Remediation)
	}
}

func TestCheckScannerPluginChecksTheNetworkAtTheTokensHost(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("ARMIS_DEFAULT_AUTH_METHOD", "")
	ei := NewEditorInstaller()
	writeFakeVenv(t, ei.PluginDir())
	mustWrite(t, filepath.Join(ei.PluginDir(), "server.py"), "# server")
	mustWrite(t, filepath.Join(ei.PluginDir(), ".installed-version"), "1.5.0")
	mustWrite(t, ei.EnvFilePath(), "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=s\n")
	stubSessions(t, nil)
	var probed string
	origProbe := networkProbe
	networkProbe = func(_ string, _ map[string]string, url string, _ time.Duration) (string, error) {
		probed = url
		return "HTTP 401", nil
	}
	t.Cleanup(func() { networkProbe = origProbe })

	var authBase, netURL string
	d := newDoctorRun(DoctorOptions{
		Handshake: true,
		AuthCheck: func(_ context.Context, baseURL, _, _ string) (string, error) {
			authBase = baseURL
			return "eu1", nil
		},
		NetCheck: func(_ context.Context, url string, _ io.Writer) bool {
			netURL = url
			return true
		},
	})
	checkScannerPlugin(d, ei)
	if authBase != "https://moose.armis.com" {
		t.Errorf("credentials exchanged at %q, want the configured host", authBase)
	}
	const eu = "https://eu.moose.armis.com/api/v1"
	if probed != eu || netURL != eu {
		t.Errorf("network checks went to %q (server) and %q (CLI), want %s", probed, netURL, eu)
	}
	wantStatus(t, checkMap(d.report), "scanner/region", StatusOK)
}
