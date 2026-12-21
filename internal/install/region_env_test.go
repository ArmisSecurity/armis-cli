package install

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// clearConnectionEnv empties every variable connectionEnvVars reads and the
// recorded region, restoring both when the test ends.
func clearConnectionEnv(t *testing.T) {
	t.Helper()
	for _, k := range append([]string{envRegion, envArmisAPI, envClientID, envClientSecret}, caEnvKeys...) {
		t.Setenv(k, "")
	}
	SetRegion("")
	t.Cleanup(func() { SetRegion("") })
}

// captureEnvNotices collects what reportEnvChanges prints.
func captureEnvNotices(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := envNotices
	envNotices = &buf
	t.Cleanup(func() { envNotices = orig })
	return &buf
}

func readEnvLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func wantPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == osWindows {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("mode = %o, want %o", got, want)
	}
}

const existingEnv = "# managed by IT\n" +
	"ARMIS_CLIENT_ID=old-id\n" +
	"ARMIS_CLIENT_SECRET=old-secret\n" +
	"\n" +
	"HTTPS_PROXY=http://proxy.corp:3128\n"

func TestWriteEnvFromEnvironmentMergesIntoExistingFile(t *testing.T) {
	for _, perm := range []os.FileMode{0o600, 0o400} {
		t.Run(perm.String(), func(t *testing.T) {
			clearConnectionEnv(t)
			notices := captureEnvNotices(t)
			t.Setenv(envClientID, "new-id")
			t.Setenv(envClientSecret, "new-secret")
			SetRegion("eu1")

			envPath := filepath.Join(t.TempDir(), ".env")
			mustWrite(t, envPath, existingEnv)
			if err := os.Chmod(envPath, perm); err != nil {
				t.Fatal(err)
			}

			if err := writeEnvFromEnvironment(envPath); err != nil {
				t.Fatalf("writeEnvFromEnvironment() = %v", err)
			}
			want := []string{
				"# managed by IT",
				"ARMIS_CLIENT_ID=old-id",
				"ARMIS_CLIENT_SECRET=old-secret",
				"",
				"HTTPS_PROXY=http://proxy.corp:3128",
				"ARMIS_REGION=eu1",
				"APPSEC_API_URL=https://eu.moose.armis.com/api/v1",
			}
			if got := readEnvLines(t, envPath); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("file =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			wantPerm(t, envPath, perm)
			if _, err := os.Stat(envPath + ".bak"); err == nil {
				t.Error("merge left a .env.bak copy of the credentials")
			}
			if !strings.Contains(notices.String(), "ARMIS_REGION=eu1") || strings.Contains(notices.String(), "secret") {
				t.Errorf("notices = %q, want the region and no credentials", notices.String())
			}

			before, _ := os.Stat(envPath)
			notices.Reset()
			if err := writeEnvFromEnvironment(envPath); err != nil {
				t.Fatalf("second run = %v", err)
			}
			after, _ := os.Stat(envPath)
			if !after.ModTime().Equal(before.ModTime()) || notices.Len() != 0 {
				t.Errorf("second run rewrote the file or printed %q; want it left alone", notices.String())
			}
		})
	}
}

func TestWriteEnvFromEnvironmentNarrowsALooseMode(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("file modes are not enforced on Windows")
	}
	clearConnectionEnv(t)
	SetRegion("eu1")
	envPath := filepath.Join(t.TempDir(), ".env")
	mustWrite(t, envPath, existingEnv)
	if err := os.Chmod(envPath, 0o644); err != nil { //nolint:gosec // G302: the loose mode is what the test narrows
		t.Fatal(err)
	}
	if err := writeEnvFromEnvironment(envPath); err != nil {
		t.Fatal(err)
	}
	wantPerm(t, envPath, 0o600)
}

func TestWriteEnvFromEnvironmentNewFile(t *testing.T) {
	t.Run("credentials and region", func(t *testing.T) {
		clearConnectionEnv(t)
		t.Setenv(envClientID, "id")
		t.Setenv(envClientSecret, "secret")
		SetRegion("eu1")
		envPath := filepath.Join(t.TempDir(), "plugin", ".env")
		if err := writeEnvFromEnvironment(envPath); err != nil {
			t.Fatal(err)
		}
		want := "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret\nARMIS_REGION=eu1\nAPPSEC_API_URL=https://eu.moose.armis.com/api/v1"
		if got := strings.Join(readEnvLines(t, envPath), "\n"); got != want {
			t.Errorf("file = %q, want %q", got, want)
		}
		wantPerm(t, envPath, 0o600)
	})

	t.Run("an SSO install without credentials still gets the region", func(t *testing.T) {
		clearConnectionEnv(t)
		t.Setenv(envRegion, "EU1")
		envPath := filepath.Join(t.TempDir(), ".env")
		if err := writeEnvFromEnvironment(envPath); err != nil {
			t.Fatal(err)
		}
		want := "ARMIS_REGION=eu1\nAPPSEC_API_URL=https://eu.moose.armis.com/api/v1"
		if got := strings.Join(readEnvLines(t, envPath), "\n"); got != want {
			t.Errorf("file = %q, want %q", got, want)
		}
		wantPerm(t, envPath, 0o600)
	})

	t.Run("nothing to write creates no file", func(t *testing.T) {
		clearConnectionEnv(t)
		envPath := filepath.Join(t.TempDir(), ".env")
		if err := writeEnvFromEnvironment(envPath); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(envPath); err == nil {
			t.Error("a .env was created with nothing to put in it")
		}
	})
}

const fakeAuthProxy = "http://u:p@proxy:3128" //nolint:gosec // G101: fake proxy credentials

func TestConnectionEnvVars(t *testing.T) {
	for _, tt := range []struct {
		name     string
		region   string
		env      map[string]string
		existing map[string]string
		want     []string
	}{
		{name: "nothing known", want: nil},
		{name: "eu1 writes the EU API URL", region: "eu1",
			want: []string{"ARMIS_REGION=eu1", "APPSEC_API_URL=https://eu.moose.armis.com/api/v1"}},
		{name: "us1 needs no API URL", region: "us1",
			want: []string{"ARMIS_REGION=us1"}},
		{name: "au1 uses the primary host", region: "au1",
			want: []string{"ARMIS_REGION=au1"}},
		{name: "us1 replaces an API URL that points at another region", region: "us1",
			existing: map[string]string{envAppsecAPI: "https://eu.moose.armis.com/api/v1"},
			want:     []string{"ARMIS_REGION=us1", "APPSEC_API_URL=https://moose.armis.com/api/v1"}},
		{name: "ARMIS_API_URL on a regional host gives the region too",
			env:  map[string]string{envArmisAPI: "https://eu.moose.armis.com/"},
			want: []string{"ARMIS_REGION=eu1", "APPSEC_API_URL=https://eu.moose.armis.com/api/v1"}},
		{name: "ARMIS_API_URL on another host sets only the API URL",
			env:  map[string]string{envArmisAPI: "https://moose.internal.example.com:8443"},
			want: []string{"APPSEC_API_URL=https://moose.internal.example.com:8443/api/v1"}},
		{name: "ARMIS_API_URL wins over the region for the API URL", region: "us1",
			env:  map[string]string{envArmisAPI: "https://eu.moose.armis.com/api/v1"},
			want: []string{"ARMIS_REGION=us1", "APPSEC_API_URL=https://eu.moose.armis.com/api/v1"}},
		{name: "CA settings are copied",
			env: map[string]string{
				"SSL_CERT_FILE":      "/ca.pem",
				"REQUESTS_CA_BUNDLE": "/b.pem",
				"SSL_CERT_DIR":       "/certs",
			},
			want: []string{"SSL_CERT_FILE=/ca.pem", "SSL_CERT_DIR=/certs", "REQUESTS_CA_BUNDLE=/b.pem"}},
		{name: "proxy settings are not copied", region: "us1",
			env: map[string]string{
				"HTTPS_PROXY": fakeAuthProxy,
				"ALL_PROXY":   fakeAuthProxy,
				"HTTP_PROXY":  fakeAuthProxy,
				"NO_PROXY":    "localhost",
			},
			want: []string{"ARMIS_REGION=us1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearConnectionEnv(t)
			SetRegion(tt.region)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			var got []string
			for _, kv := range connectionEnvVars(tt.existing) {
				got = append(got, kv[0]+"="+kv[1])
			}
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("connectionEnvVars() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWriteEnvFromEnvironmentFillsMissingCredentials(t *testing.T) {
	for _, tt := range []struct {
		name, file, want string
	}{
		{name: "an empty file gets both",
			file: "",
			want: "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret"},
		{name: "a file with other settings gets both",
			file: "SSL_CERT_FILE=/ca.pem\n",
			want: "SSL_CERT_FILE=/ca.pem\nARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret"},
		{name: "the same client ID gets its secret",
			file: "ARMIS_CLIENT_ID=id\n",
			want: "ARMIS_CLIENT_ID=id\nARMIS_CLIENT_SECRET=secret"},
		{name: "another client ID gets no secret",
			file: "ARMIS_CLIENT_ID=other-id\n",
			want: "ARMIS_CLIENT_ID=other-id"},
		{name: "a secret without an ID is left alone",
			file: "ARMIS_CLIENT_SECRET=other-secret\n",
			want: "ARMIS_CLIENT_SECRET=other-secret"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clearConnectionEnv(t)
			notices := captureEnvNotices(t)
			t.Setenv(envClientID, "id")
			t.Setenv(envClientSecret, "secret")
			envPath := filepath.Join(t.TempDir(), ".env")
			mustWrite(t, envPath, tt.file)

			if err := writeEnvFromEnvironment(envPath); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(readEnvLines(t, envPath), "\n"); got != tt.want {
				t.Errorf("file = %q, want %q", got, tt.want)
			}
			if strings.Contains(notices.String(), "secret") {
				t.Errorf("notices print a credential: %q", notices.String())
			}
		})
	}
}

func TestWriteEnvFromEnvironmentReplacesAConflictingAPIURL(t *testing.T) {
	clearConnectionEnv(t)
	notices := captureEnvNotices(t)
	t.Setenv("HTTPS_PROXY", fakeAuthProxy)
	SetRegion("eu1")
	envPath := filepath.Join(t.TempDir(), ".env")
	mustWrite(t, envPath, "ARMIS_CLIENT_ID=id\nAPPSEC_API_URL=https://moose.armis.com/api/v1\nHTTPS_PROXY=http://proxy.corp:3128\n")

	if err := writeEnvFromEnvironment(envPath); err != nil {
		t.Fatal(err)
	}
	want := "ARMIS_CLIENT_ID=id\nAPPSEC_API_URL=https://eu.moose.armis.com/api/v1\nHTTPS_PROXY=http://proxy.corp:3128\nARMIS_REGION=eu1"
	if got := strings.Join(readEnvLines(t, envPath), "\n"); got != want {
		t.Errorf("file = %q, want %q", got, want)
	}
	out := notices.String()
	if s := "APPSEC_API_URL=https://eu.moose.armis.com/api/v1 (was https://moose.armis.com/api/v1)"; !strings.Contains(out, s) {
		t.Errorf("notices = %q, want %q", out, s)
	}
	if strings.Contains(out, "PROXY") {
		t.Errorf("notices = %q, want the file's own proxy left alone", out)
	}
}
