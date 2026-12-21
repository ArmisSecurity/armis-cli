package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
	"github.com/ArmisSecurity/armis-cli/internal/install"
)

// installRegionLookup is install.ValidateCredentials, swappable in tests.
var installRegionLookup = install.ValidateCredentials

// prepareInstallRegion tells the install package which region to write into
// the .env files: --region/ARMIS_REGION when set. Otherwise, when creds is
// non-nil, it asks the auth service which region the credentials belong to.
func prepareInstallRegion(creds *clientCredentials) {
	install.SetRegion(region)
	lookupInstallRegion(creds)
}

// lookupInstallRegion records the region of creds unless a region or API URL
// is configured or creds is nil. A failed lookup is a warning: the install
// goes on without a region.
func lookupInstallRegion(creds *clientCredentials) {
	if region != "" || useDev || os.Getenv("ARMIS_API_URL") != "" || creds == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "Looking up your tenant's region...")
	found, err := installRegionLookup(creds.id, creds.secret)
	if err != nil {
		msg, _, _ := strings.Cut(err.Error(), "\n")
		fmt.Fprintf(os.Stderr, "  ⚠ Could not look up the region: %s\n", msg)
		fmt.Fprintf(os.Stderr, "    Set ARMIS_REGION (%s) and re-run if your tenant is not in us1.\n\n", strings.Join(auth.Regions, ", "))
		return
	}
	recordDiscoveredRegion(found)
}

// recordDiscoveredRegion keeps the region a token exchange reported, unless
// the user pinned one. A code the CLI does not know is dropped.
func recordDiscoveredRegion(found string) {
	if region != "" {
		return
	}
	code, err := auth.NormalizeRegion(found)
	if err != nil || code == "" {
		return
	}
	install.SetRegion(code)
}

// installCredentials returns the client credentials an install can look the
// region up with: those in the environment, else those an earlier install
// saved, else nil.
func installCredentials() *clientCredentials {
	id, secret := os.Getenv("ARMIS_CLIENT_ID"), os.Getenv("ARMIS_CLIENT_SECRET")
	if id != "" && secret != "" {
		return &clientCredentials{id: id, secret: secret}
	}
	return storedInstallCredentials()
}

// storedInstallCredentials returns the client credentials in the .env files
// an earlier install wrote, or nil.
func storedInstallCredentials() *clientCredentials {
	if id, secret, ok := install.StoredCredentials(); ok {
		return &clientCredentials{id: id, secret: secret}
	}
	return nil
}
