package install

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
	"github.com/Masterminds/semver/v3"
)

// lastRegionBlindRelease is the newest scanner release that reads only
// APPSEC_API_URL; later releases also route by ARMIS_REGION.
const lastRegionBlindRelease = "1.4.2"

const envAppsecEnv = "APPSEC_ENV"

// Endpoint is the Armis API a scanner server calls, resolved from its .env.
type Endpoint struct {
	// APIURL is the URL the server sends requests to, ending in /api/v1.
	APIURL string
	// Issuer is APIURL's root, which keys the server's login in
	// ~/.armis/.sessions.
	Issuer string
	// Source names the setting that chose APIURL.
	Source string
	// Ignored notes a setting the installed server does not read.
	Ignored string
	// Rejected explains a setting that makes the server fail every scan.
	Rejected string
	// FollowsToken is set when nothing pins the host and the server moves to
	// the host of the region its token is issued for.
	FollowsToken bool
}

// readsRegion reports whether the scanner release routes by ARMIS_REGION. An
// unknown version is treated as the latest release that does not.
func readsRegion(version string) bool {
	if version == "" {
		return false
	}
	v, err := semver.NewVersion(version)
	if err != nil {
		return true
	}
	return v.GreaterThan(semver.MustParse(lastRegionBlindRelease))
}

// scannerEndpoint resolves the API the scanner server of the given version
// calls: APPSEC_API_URL, else APPSEC_ENV=dev, else ARMIS_REGION (on releases
// that read it), else the primary host. A value in the .env wins over the
// same variable in the doctor's own environment.
func scannerEndpoint(env map[string]string, version string) Endpoint {
	get := func(k string) (string, string) {
		if v := strings.TrimSpace(env[k]); v != "" {
			return v, k + " in .env"
		}
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v, k + " in this shell only"
		}
		return "", ""
	}

	regionValue, regionSource := get(envRegion)
	regionCode, regionErr := auth.NormalizeRegion(regionValue)
	devValue, devSource := get(envAppsecEnv)
	var ep Endpoint
	switch apiURL, apiSource := get(envAppsecAPI); {
	case apiURL != "":
		ep = Endpoint{APIURL: apiURL, Source: apiSource}
	case strings.EqualFold(devValue, "dev"):
		ep = Endpoint{APIURL: appsecDevURL, Source: devSource}
	case regionValue != "" && readsRegion(version) && regionErr != nil:
		ep = Endpoint{APIURL: appsecProdURL, Source: regionSource,
			Rejected: fmt.Sprintf("the MCP server rejects %s=%s; every scan will fail; valid: %s",
				envRegion, regionValue, strings.Join(auth.Regions, ", "))}
	case regionCode != "" && readsRegion(version):
		ep = Endpoint{APIURL: auth.RegionalBaseURL(regionCode) + "/api/v1", Source: regionSource}
	default:
		ep = Endpoint{APIURL: appsecProdURL, Source: "default", FollowsToken: readsRegion(version)}
		switch {
		case regionErr != nil:
			ep.Ignored = fmt.Sprintf("%s=%s is not a region (%s)", envRegion, regionValue, strings.Join(auth.Regions, ", "))
		case regionCode != "":
			ep.Ignored = fmt.Sprintf("%s=%s is not read by scanner v%s or older; only %s is", envRegion, regionCode, lastRegionBlindRelease, envAppsecAPI)
		}
	}
	ep.Issuer = APIRoot(ep.APIURL)
	return ep
}

// describe is the endpoint's row in the report.
func (ep Endpoint) describe() string {
	s := ep.APIURL + " (" + ep.Source
	if ep.FollowsToken {
		s += "; scans follow the token's region"
	}
	s += ")"
	if ep.Ignored != "" {
		s += "; " + ep.Ignored
	}
	return s
}

func (ep Endpoint) rejectedHint() string {
	return fmt.Sprintf("Set %s to one of %s, or remove it (%s), then restart your editor.",
		envRegion, strings.Join(auth.Regions, ", "), ep.Source)
}

// regionalIssuers are the hosts a server with nothing pinning its host looks
// for a login under, in the order it prefers them.
var regionalIssuers = []string{auth.RegionalBaseURL("us1"), auth.RegionalBaseURL("eu1")}

// sessionIssuers lists the issuers whose armis-cli login the server can sign
// in with.
func (ep Endpoint) sessionIssuers() []string {
	if ep.FollowsToken {
		return regionalIssuers
	}
	return []string{ep.Issuer}
}

// ScannerEndpoint resolves the API the installed scanner server calls. ok is
// false when nothing is installed.
func ScannerEndpoint() (Endpoint, bool) {
	ei := NewEditorInstaller()
	if ReadManifest(ei.PluginDir()) == nil {
		return Endpoint{}, false
	}
	env, _ := parseEnvFile(ei.EnvFilePath())
	return scannerEndpoint(env, ei.GetInstalledVersion()), true
}

// usableSessions returns the logins in ~/.armis/.sessions that can still
// authenticate, keyed by issuer. A var so tests can stub it.
var usableSessions = func() map[string]*auth.StoredToken {
	store := auth.NewTokenStore()
	out := make(map[string]*auth.StoredToken)
	for _, env := range store.Environments() {
		tok, _ := store.Load(env)
		if tok != nil && (tok.RefreshToken != "" || tok.ExpiresAt.After(time.Now())) {
			out[APIRoot(env)] = tok
		}
	}
	return out
}

// sessionRegion is the region a login's access token was issued for, else
// the region stored with it.
func sessionRegion(tok *auth.StoredToken) string {
	if r := auth.TokenRegion(tok.AccessToken); r != "" {
		return r
	}
	return tok.Region
}

func sessionIssuedAt(tok *auth.StoredToken) time.Time {
	if t := auth.TokenIssuedAt(tok.AccessToken); !t.IsZero() {
		return t
	}
	return tok.ExpiresAt
}

// chooseSession picks the login the server signs in with from the sessions
// under issuers: the only one; else the one whose token region its own issuer
// serves (a login filed under another region's issuer is stale); else the
// most recently issued, the earlier issuer winning a tie. issuer is "" when
// there is none.
func chooseSession(sessions map[string]*auth.StoredToken, issuers []string) (string, *auth.StoredToken) {
	var found, consistent []string
	for _, i := range issuers {
		tok := sessions[i]
		if tok == nil {
			continue
		}
		found = append(found, i)
		if code, err := auth.NormalizeRegion(sessionRegion(tok)); err == nil && code != "" && auth.RegionalBaseURL(code) == i {
			consistent = append(consistent, i)
		}
	}
	pool := found
	if len(consistent) > 0 {
		pool = consistent
	}
	if len(pool) == 0 {
		return "", nil
	}
	best := pool[0]
	for _, i := range pool[1:] {
		if sessionIssuedAt(sessions[i]).After(sessionIssuedAt(sessions[best])) {
			best = i
		}
	}
	return best, sessions[best]
}

// checkSessionLogin records the credentials check of a server with no client
// credentials, which signs in with an armis-cli login under one of issuers
// (none means any login will do). missing is the detail shown when there is
// no login.
func checkSessionLogin(report *DoctorReport, component string, issuers []string, missing string) {
	sessions := usableSessions()
	if len(issuers) == 0 && len(sessions) > 0 {
		report.add(component, "credentials", StatusOK, sessionCredentialsDetail).short("armis-cli login")
		return
	}
	if issuer, _ := chooseSession(sessions, issuers); issuer != "" {
		report.add(component, "credentials", StatusOK,
			"no client credentials in .env; the server will use the armis-cli login for "+issuer+" in ~/.armis/.sessions").
			short("armis-cli login")
		return
	}
	if len(sessions) == 0 {
		report.add(component, "credentials", StatusWarn, missing).hint(credentialsMissingHint)
		return
	}
	others := make([]string, 0, len(sessions))
	for k := range sessions {
		others = append(others, k)
	}
	sort.Strings(others)
	report.add(component, "credentials", StatusFail,
		fmt.Sprintf("the server signs in at %s, but ~/.armis/.sessions only has a login for %s",
			strings.Join(issuers, " or "), strings.Join(others, ", "))).
		hint(wrongIssuerHint(issuers[0], others))
}

func wrongIssuerHint(issuer string, others []string) string {
	login := "armis-cli auth login"
	if r := auth.RegionForBaseURL(issuer); r != "" {
		login = "ARMIS_REGION=" + r + " armis-cli auth login"
	} else if issuer != auth.ProductionBaseURL {
		login = "ARMIS_API_URL=" + issuer + " armis-cli auth login"
	}
	hint := "Sign in for the host the server calls: " + login + "."
	for _, o := range others {
		if r := auth.RegionForBaseURL(o); r != "" {
			hint += fmt.Sprintf(" If your tenant is in %s, instead point the server at %s: set %s=%s/api/v1 in its .env, then restart your editor.", r, o, envAppsecAPI, o)
			break
		}
	}
	return hint
}

// regionalIssuer reports whether issuer is the data plane of a known region;
// other hosts (dev, a local stack, a gateway) have no region to compare.
func regionalIssuer(issuer string) bool {
	for _, r := range auth.Regions {
		if auth.RegionalBaseURL(r) == issuer {
			return true
		}
	}
	return false
}

// checkRegion compares the region a token was issued for with the host the
// server calls, and fails when the server would present it to another
// region's API. how names where the token came from. It returns the endpoint
// the server calls once it holds the token.
func checkRegion(report *DoctorReport, component string, ep Endpoint, tokenRegion, how, envFile string) Endpoint {
	code, err := auth.NormalizeRegion(tokenRegion)
	if ep.Rejected != "" || err != nil || code == "" || !regionalIssuer(ep.Issuer) {
		return ep
	}
	want := auth.RegionalBaseURL(code)
	if ep.FollowsToken {
		report.add(component, "region", StatusOK,
			fmt.Sprintf("the MCP follows the token's region (%s) → %s; nothing in .env pins the host", code, want)).
			short("region " + code)
		return Endpoint{APIURL: want + "/api/v1", Issuer: want, Source: "the token's region", FollowsToken: true}
	}
	if want == ep.Issuer {
		report.add(component, "region", StatusOK,
			fmt.Sprintf("the %s is for %s, which %s serves", how, code, ep.Issuer)).short("region " + code)
		return ep
	}
	report.add(component, "region", StatusFail,
		fmt.Sprintf("the MCP server will call %s (%s), but your tenant is in %s (%s)", ep.Issuer, ep.Source, code, want)).
		hint(fmt.Sprintf("Set %s=%s/api/v1 in %s, then restart your editor.", envAppsecAPI, want, envFile))
	return ep
}

// ssoOptIn reports whether the server ignores its client credentials and signs
// in with the armis-cli login, and where that choice was made.
func ssoOptIn(env map[string]string) (bool, string) {
	if strings.EqualFold(strings.TrimSpace(env["ARMIS_DEFAULT_AUTH_METHOD"]), "sso") {
		return true, "in .env"
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARMIS_DEFAULT_AUTH_METHOD")), "sso") {
		return true, "in this shell only, which editors don't inherit"
	}
	return false, ""
}
