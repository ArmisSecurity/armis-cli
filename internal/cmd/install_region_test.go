package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArmisSecurity/armis-cli/internal/install"
)

// withInstallRegion sets the root --region value for one test.
func withInstallRegion(t *testing.T, code string) {
	t.Helper()
	orig := region
	region = code
	t.Cleanup(func() {
		region = orig
		install.SetRegion("")
	})
}

// stubRegionLookup replaces the token exchange install uses to find the
// tenant's region and counts its calls.
func stubRegionLookup(t *testing.T, found string, err error) *int {
	t.Helper()
	calls := 0
	orig := installRegionLookup
	installRegionLookup = func(string, string) (string, error) {
		calls++
		return found, err
	}
	t.Cleanup(func() { installRegionLookup = orig })
	return &calls
}

// pinnedRegionInstallHome is pinnedInstallHome with --plugin-version set to
// the pin, since runInstall resets the pin from that flag.
func pinnedRegionInstallHome(t *testing.T) string {
	t.Helper()
	home := pinnedInstallHome(t)
	if err := os.MkdirAll(filepath.Join(home, ".copilot"), 0o750); err != nil {
		t.Fatal(err)
	}
	f := installCmd.Flags().Lookup("plugin-version")
	if err := f.Value.Set("1.4.2"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Value.Set(f.DefValue) })
	return home
}

func sharedEnvPath(home string) string {
	return filepath.Join(home, ".armis", "plugins", "armis-appsec-mcp", ".env")
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallMergesTheRegionIntoAnExistingEnv(t *testing.T) {
	home := pinnedRegionInstallHome(t)
	envPath := sharedEnvPath(home)
	const existing = "# set by IT\nARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret\nAPPSEC_API_URL=https://moose.armis.com/api/v1\n"
	if err := os.WriteFile(envPath, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	withInstallRegion(t, "eu1")
	calls := stubRegionLookup(t, "us1", nil)

	var err error
	stderr := captureStderr(t, func() { err = runInstall(installCmd, []string{"copilot"}) })
	if err != nil {
		t.Fatalf("runInstall() = %v", err)
	}
	if *calls != 0 {
		t.Errorf("region lookup ran %d times although --region was given", *calls)
	}
	want := "# set by IT\nARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret\nAPPSEC_API_URL=https://eu.moose.armis.com/api/v1\nARMIS_REGION=eu1\n"
	if got := readFile(t, envPath); got != want {
		t.Errorf(".env =\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(stderr, "APPSEC_API_URL=https://eu.moose.armis.com/api/v1 (was https://moose.armis.com/api/v1)") {
		t.Errorf("stderr should say what changed, got:\n%s", stderr)
	}

	stderr = captureStderr(t, func() { err = runInstall(installCmd, []string{"copilot"}) })
	if err != nil {
		t.Fatalf("second runInstall() = %v", err)
	}
	if got := readFile(t, envPath); got != want || strings.Contains(stderr, "Set in") {
		t.Errorf("second run changed the .env (%q) or reported a change:\n%s", got, stderr)
	}
}

func TestInstallUsesTheRegionOfTheCredentials(t *testing.T) {
	for _, tt := range []struct {
		name      string
		found     string
		lookupErr error
		wantEnv   string
		wantWarn  bool
	}{
		{name: "eu1 tenant", found: "eu1", wantEnv: "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret\nARMIS_REGION=eu1\nAPPSEC_API_URL=https://eu.moose.armis.com/api/v1\n"},
		{name: "unknown code is dropped", found: "xx9", wantEnv: "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret\n"},
		{name: "failed lookup is a warning", lookupErr: errors.New("authentication failed: invalid credentials\nhelp text"), wantEnv: "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret\n", wantWarn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			home := pinnedRegionInstallHome(t)
			t.Setenv("ARMIS_CLIENT_ID", "id")
			t.Setenv("ARMIS_CLIENT_SECRET", "secret")
			withInstallRegion(t, "")
			calls := stubRegionLookup(t, tt.found, tt.lookupErr)

			var err error
			stderr := captureStderr(t, func() { err = runInstall(installCmd, []string{"copilot"}) })
			if err != nil {
				t.Fatalf("runInstall() = %v", err)
			}
			if *calls != 1 {
				t.Errorf("region lookup ran %d times, want 1", *calls)
			}
			if got := readFile(t, sharedEnvPath(home)); got != tt.wantEnv {
				t.Errorf(".env = %q, want %q", got, tt.wantEnv)
			}
			warned := strings.Contains(stderr, "Could not look up the region: authentication failed: invalid credentials")
			if warned != tt.wantWarn || strings.Contains(stderr, "help text") {
				t.Errorf("warning shown = %v, want %v; stderr:\n%s", warned, tt.wantWarn, stderr)
			}
		})
	}
}

func TestInstallWithoutCredentialsSkipsTheRegionLookup(t *testing.T) {
	home := pinnedRegionInstallHome(t)
	withInstallRegion(t, "")
	calls := stubRegionLookup(t, "eu1", nil)
	var err error
	captureStderr(t, func() { err = runInstall(installCmd, []string{"copilot"}) })
	if err != nil {
		t.Fatalf("runInstall() = %v", err)
	}
	if *calls != 0 {
		t.Errorf("region lookup ran %d times without credentials", *calls)
	}
	if _, statErr := os.Stat(sharedEnvPath(home)); statErr == nil {
		t.Error("a .env was written with nothing to put in it")
	}
}

func TestInstallLooksUpTheRegionWithTheSavedCredentials(t *testing.T) {
	home := pinnedRegionInstallHome(t)
	envPath := sharedEnvPath(home)
	if err := os.WriteFile(envPath, []byte("ARMIS_CLIENT_ID=saved-id\nARMIS_CLIENT_SECRET=saved-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withInstallRegion(t, "")
	var gotID string
	orig := installRegionLookup
	installRegionLookup = func(id, _ string) (string, error) {
		gotID = id
		return "eu1", nil
	}
	t.Cleanup(func() { installRegionLookup = orig })

	var err error
	captureStderr(t, func() { err = runInstall(installCmd, []string{"copilot"}) })
	if err != nil {
		t.Fatalf("runInstall() = %v", err)
	}
	if gotID != "saved-id" {
		t.Errorf("looked up with %q, want the saved client ID", gotID)
	}
	want := "ARMIS_CLIENT_ID=saved-id\nARMIS_CLIENT_SECRET=saved-secret\nARMIS_REGION=eu1\nAPPSEC_API_URL=https://eu.moose.armis.com/api/v1\n"
	if got := readFile(t, envPath); got != want {
		t.Errorf(".env = %q, want %q", got, want)
	}
}
