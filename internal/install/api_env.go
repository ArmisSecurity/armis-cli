package install

import (
	"regexp"
	"strings"
)

const (
	envRegion    = "ARMIS_REGION"
	envAppsecAPI = "APPSEC_API_URL"
)

var apiVersionSuffix = regexp.MustCompile(`(?i)/api/v\d+$`)

// APIRoot strips a trailing slash and /api/vN from an API URL, leaving the
// host root that the token store keys sessions by.
func APIRoot(apiURL string) string {
	u := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	return strings.TrimRight(apiVersionSuffix.ReplaceAllString(u, ""), "/")
}
