package auth

import (
	"fmt"
	"strings"
)

// Regions lists the region codes the CLI accepts, in the order they are shown.
var Regions = []string{"us1", "eu1", "au1"}

// NormalizeRegion trims and lowercases a region code and checks it against
// Regions. An empty value means "no region" and is returned as "" with no
// error; any other value outside Regions is an error listing the valid codes.
func NormalizeRegion(raw string) (string, error) {
	code := strings.ToLower(strings.TrimSpace(raw))
	if code == "" {
		return "", nil
	}
	for _, r := range Regions {
		if code == r {
			return code, nil
		}
	}
	return "", fmt.Errorf("unknown region %q: valid regions are %s", raw, strings.Join(Regions, ", "))
}

// RegionForBaseURL returns the region whose data plane alone lives at baseURL,
// or "" when the host is not a regional host or is shared by several regions
// (the primary host serves us1 and au1).
func RegionForBaseURL(baseURL string) string {
	issuer := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	var match string
	for _, r := range Regions {
		if RegionalBaseURL(r) != issuer {
			continue
		}
		if match != "" {
			return ""
		}
		match = r
	}
	return match
}

// TokenRegion returns the region claim of a JWT the CLI just obtained from the
// auth service, or "" when the token has none or cannot be decoded.
func TokenRegion(token string) string {
	claims, err := parseJWTClaims(token)
	if err != nil {
		return ""
	}
	return claims.Region
}
