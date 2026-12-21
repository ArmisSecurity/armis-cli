package install

import (
	"archive/tar"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/testutil"
)

func TestFetchLatestRelease(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.2.3","tarball_url":"https://api.github.com/repos/test/tarball/v1.2.3"}`))
	}))
	defer server.Close()

	pi := &PluginInstaller{
		httpClient:        server.Client(),
		releasesURL:       server.URL,
		skipURLValidation: true,
	}

	release, err := pi.fetchLatestRelease()
	if err != nil {
		t.Fatalf("fetchLatestRelease() error: %v", err)
	}
	if release.TagName != "v1.2.3" {
		t.Errorf("TagName = %q, want %q", release.TagName, "v1.2.3")
	}
	if release.TarballURL == "" {
		t.Error("TarballURL should not be empty")
	}
}

func TestFetchLatestRelease_NoRelease(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	pi := &PluginInstaller{
		httpClient:        server.Client(),
		releasesURL:       server.URL,
		skipURLValidation: true,
	}

	_, err := pi.fetchLatestRelease()
	if err == nil {
		t.Fatal("expected error for 404 response")
	}
}

func TestCheckPython_NotFound(t *testing.T) {
	// Stripping PATH makes exec.LookPath fail for every candidate, so findPython
	// returns "" deterministically regardless of what is installed on the host.
	t.Setenv("PATH", "")

	err := CheckPython()
	if err == nil {
		t.Fatal("expected error when no Python interpreter is on PATH")
	}
	msg := err.Error()
	if !strings.Contains(msg, "Python 3.11+") {
		t.Errorf("error should mention the required version, got: %q", msg)
	}
	// The message must list the interpreter names tried so users know what to install.
	for _, name := range pythonCandidates {
		if !strings.Contains(msg, name) {
			t.Errorf("error should list candidate %q, got: %q", name, msg)
		}
	}
	// And it must include an actionable, OS-specific install hint (second line).
	if !strings.Contains(msg, "\n") {
		t.Errorf("error should include an install hint on a second line, got: %q", msg)
	}
}

func TestCheckPython_Found(t *testing.T) {
	// Make the success path deterministic by planting a stub interpreter on PATH
	// that reports a >= 3.11 version, instead of depending on the host's Python.
	// The stub is a shell script, which exec.LookPath only runs as a bare command
	// on Unix; on Windows it would need a .exe/.bat shim, so fall back there to
	// asserting against a real host interpreter (skipping if none is present).
	if runtime.GOOS == osWindows {
		if findPython() == "" {
			t.Skip("no Python 3.11+ interpreter available on this Windows host")
		}
		if err := CheckPython(); err != nil {
			t.Errorf("CheckPython() = %v, want nil when a 3.11+ interpreter is present", err)
		}
		return
	}

	dir := t.TempDir()
	// findPython runs `<interp> -c "import sys; print(sys.version_info >= (3, 11))"`
	// and accepts the interpreter only when it prints exactly "True". The stub
	// prints True regardless of args, which is all the version probe needs.
	stub := filepath.Join(dir, "python3.11")
	script := "#!/bin/sh\necho True\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil { //nolint:gosec // test stub must be executable
		t.Fatal(err)
	}
	// Restrict PATH to the stub dir so findPython resolves our stub, not a real
	// host Python that might be a different version.
	t.Setenv("PATH", dir)

	if err := CheckPython(); err != nil {
		t.Errorf("CheckPython() = %v, want nil when a 3.11+ interpreter is on PATH", err)
	}
}

func TestDownloadAndExtract(t *testing.T) {
	tarball := createTestTarball(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarball)
	}))
	defer server.Close()

	pi := &PluginInstaller{
		httpClient:        server.Client(),
		skipURLValidation: true,
	}

	destDir := filepath.Join(t.TempDir(), "extract")
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := pi.downloadAndExtract(server.URL, destDir); err != nil {
		t.Fatalf("downloadAndExtract() error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(destDir, "server.py")); err != nil {
		t.Error("server.py not extracted")
	}
	if _, err := os.Stat(filepath.Join(destDir, "requirements.txt")); err != nil {
		t.Error("requirements.txt not extracted")
	}
}

func TestDownloadAndExtractFlattensPrefix(t *testing.T) {
	tarball := createTestTarball(t, true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarball)
	}))
	defer server.Close()

	pi := &PluginInstaller{
		httpClient:        server.Client(),
		skipURLValidation: true,
	}

	destDir := filepath.Join(t.TempDir(), "extract")
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := pi.downloadAndExtract(server.URL, destDir); err != nil {
		t.Fatalf("downloadAndExtract() error: %v", err)
	}

	for _, f := range []string{"server.py", "requirements.txt"} {
		if _, err := os.Stat(filepath.Join(destDir, f)); err != nil {
			t.Errorf("expected file %q not found in extracted directory", f)
		}
	}
}

func TestDownloadAndExtractRejectsTraversal(t *testing.T) {
	tarball := createTraversalTarball(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarball)
	}))
	defer server.Close()

	pi := &PluginInstaller{
		httpClient:        server.Client(),
		skipURLValidation: true,
	}

	destDir := filepath.Join(t.TempDir(), "extract")
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := pi.downloadAndExtract(server.URL, destDir); err != nil {
		t.Fatalf("downloadAndExtract() error: %v", err)
	}

	// The legitimate file should be extracted
	if _, err := os.Stat(filepath.Join(destDir, "safe.txt")); err != nil {
		t.Error("safe.txt should be extracted")
	}

	// Traversal files must not escape destDir
	if _, err := os.Stat(filepath.Join(destDir, "..", "escaped.txt")); err == nil {
		t.Error("path traversal file escaped destDir")
	}
}

func TestPluginInstalledVersion(t *testing.T) {
	pi := newPluginInstaller()
	if v := pi.InstalledVersion(); v != "" {
		t.Errorf("InstalledVersion() = %q, want empty", v)
	}
	pi.installedVersion = testVersion
	if v := pi.InstalledVersion(); v != testVersion {
		t.Errorf("InstalledVersion() = %q, want %q", v, testVersion)
	}
}

func TestFindPython(t *testing.T) {
	_ = findPython()
}

func TestCreatePluginVenvRequiresPython(t *testing.T) {
	// Empty PATH means findPython finds nothing, so the venv build must fail
	// with the shared actionable "no suitable Python" guidance.
	t.Setenv("PATH", t.TempDir())

	err := createPluginVenv(t.TempDir())
	if err == nil {
		t.Fatal("expected error when no Python interpreter is available")
	}
	if !testutil.ContainsSubstring(err.Error(), "Python") {
		t.Errorf("error should mention Python, got: %v", err)
	}
}

func TestValidateGitHubURL(t *testing.T) {
	download := []string{githubAPIHost, githubCodeloadHost}
	tests := []struct {
		name    string
		url     string
		hosts   []string
		wantErr bool
	}{
		{"valid", "https://api.github.com/repos/test/releases/latest", nil, false},
		{"http scheme", "http://api.github.com/repos/test", nil, true},
		{"wrong host", "https://evil.com/repos/test", nil, true},
		{"malformed", "://bad", nil, true},
		{"codeload is not an API host", "https://codeload.github.com/o/r/tar.gz/refs/tags/v1", nil, true},
		{"codeload download", "https://codeload.github.com/o/r/tar.gz/refs/tags/v1", download, false},
		{"lookalike download host", "https://codeload.github.com.evil.com/o/r", download, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGitHubURL(tt.url, tt.hosts...)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateGitHubURL(%q) error = %v, wantErr %v", tt.url, err, tt.wantErr)
			}
		})
	}
}

func TestWriteEnvFromEnvironment(t *testing.T) {
	clearConnectionEnv(t)
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")

	t.Run("writes env when both vars set", func(t *testing.T) {
		t.Setenv("ARMIS_CLIENT_ID", "test-id")
		t.Setenv("ARMIS_CLIENT_SECRET", "test-secret")

		if err := writeEnvFromEnvironment(envPath); err != nil {
			t.Fatalf("writeEnvFromEnvironment() returned error: %v", err)
		}

		b, err := os.ReadFile(filepath.Clean(envPath))
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if !searchString(content, "ARMIS_CLIENT_ID=test-id") {
			t.Error("missing ARMIS_CLIENT_ID")
		}
		if !searchString(content, "ARMIS_CLIENT_SECRET=test-secret") {
			t.Error("missing ARMIS_CLIENT_SECRET")
		}

		if runtime.GOOS != "windows" {
			info, _ := os.Stat(envPath)
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("file permissions = %o, want 600", perm)
			}
		}
	})

	t.Run("keeps the credentials of an existing file", func(t *testing.T) {
		t.Setenv("ARMIS_CLIENT_ID", "new-id")
		t.Setenv("ARMIS_CLIENT_SECRET", "new-secret")

		if err := writeEnvFromEnvironment(envPath); err != nil {
			t.Errorf("writeEnvFromEnvironment() returned error for existing file: %v", err)
		}

		b, _ := os.ReadFile(filepath.Clean(envPath))
		if searchString(string(b), "new-id") {
			t.Error("existing file was overwritten")
		}
	})

	t.Run("skips when vars missing", func(t *testing.T) {
		freshPath := filepath.Join(t.TempDir(), ".env")
		t.Setenv("ARMIS_CLIENT_ID", "")
		t.Setenv("ARMIS_CLIENT_SECRET", "")

		if err := writeEnvFromEnvironment(freshPath); err != nil {
			t.Errorf("writeEnvFromEnvironment() returned error with empty vars: %v", err)
		}
		if _, err := os.Stat(freshPath); err == nil {
			t.Error("file should not exist when vars are empty")
		}
	})

	t.Run("skips when only one var set", func(t *testing.T) {
		freshPath := filepath.Join(t.TempDir(), ".env")
		t.Setenv("ARMIS_CLIENT_ID", "test-id")
		t.Setenv("ARMIS_CLIENT_SECRET", "")

		if err := writeEnvFromEnvironment(freshPath); err != nil {
			t.Errorf("writeEnvFromEnvironment() returned error with only client ID: %v", err)
		}
	})

	t.Run("returns error when stat fails for non-permission reasons", func(t *testing.T) {
		t.Setenv("ARMIS_CLIENT_ID", "test-id")
		t.Setenv("ARMIS_CLIENT_SECRET", "test-secret")

		// Use a path inside a file (not a directory) to trigger a non-IsNotExist stat error
		regularFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		badPath := filepath.Join(regularFile, ".env")

		err := writeEnvFromEnvironment(badPath)
		if err == nil {
			t.Error("writeEnvFromEnvironment() should return error when stat fails unexpectedly")
		}
	})
}

func TestWriteEnvFromValues(t *testing.T) {
	t.Run("writes credentials to new file", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, ".env")

		if err := WriteEnvFromValues(envPath, "my-id", "my-secret"); err != nil {
			t.Fatalf("WriteEnvFromValues() error = %v", err)
		}

		b, err := os.ReadFile(filepath.Clean(envPath))
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if !searchString(content, "ARMIS_CLIENT_ID=my-id") {
			t.Error("missing ARMIS_CLIENT_ID")
		}
		if !searchString(content, "ARMIS_CLIENT_SECRET=my-secret") {
			t.Error("missing ARMIS_CLIENT_SECRET")
		}

		if runtime.GOOS != "windows" {
			info, _ := os.Stat(envPath)
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("file permissions = %o, want 600", perm)
			}
		}
	})

	t.Run("backs up existing file", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, ".env")

		if err := os.WriteFile(envPath, []byte("OLD_DATA=true\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := WriteEnvFromValues(envPath, "new-id", "new-secret"); err != nil {
			t.Fatalf("WriteEnvFromValues() error = %v", err)
		}

		// Check backup exists
		bakPath := envPath + ".bak"
		bakData, err := os.ReadFile(filepath.Clean(bakPath))
		if err != nil {
			t.Fatalf("backup file not created: %v", err)
		}
		if string(bakData) != "OLD_DATA=true\n" {
			t.Errorf("backup content = %q, want %q", string(bakData), "OLD_DATA=true\n")
		}

		// Check new file has updated content
		newData, _ := os.ReadFile(filepath.Clean(envPath))
		if !searchString(string(newData), "ARMIS_CLIENT_ID=new-id") {
			t.Error("new file missing updated credentials")
		}
	})

	t.Run("creates parent directories", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, "nested", "dir", ".env")

		if err := WriteEnvFromValues(envPath, "id", "secret"); err != nil {
			t.Fatalf("WriteEnvFromValues() error = %v", err)
		}

		if _, err := os.Stat(envPath); err != nil {
			t.Errorf("file not created: %v", err)
		}
	})
}

func createSubtreeTarball(t *testing.T) []byte {
	t.Helper()

	tmpFile := filepath.Join(t.TempDir(), "subtree.tar.gz")
	f, err := os.Create(filepath.Clean(tmpFile))
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	writeEntry := func(name string, data []byte) {
		t.Helper()
		hdr := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}

	const root = "ArmisSecurity-armis-knowledge-mcp-abc1234/"
	writeEntry(root+"prod/bridge.py", []byte("print('bridge')\n"))
	writeEntry(root+"prod/requirements.txt", []byte("mcp>=1.8,<2\n"))
	writeEntry(root+"dev/bridge.py", []byte("print('dev bridge')\n"))
	writeEntry(root+"README.md", []byte("# readme\n"))

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(filepath.Clean(tmpFile))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDownloadAndExtractTarballSelectsSubtree(t *testing.T) {
	tarball := createSubtreeTarball(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarball)
	}))
	defer server.Close()

	destDir := filepath.Join(t.TempDir(), "extract")
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := downloadAndExtractTarball(server.Client(), server.URL, destDir, "prod/", true); err != nil {
		t.Fatalf("downloadAndExtractTarball() error: %v", err)
	}

	// Subtree contents land at the destination root, without the "prod/" prefix.
	for _, want := range []string{"bridge.py", "requirements.txt"} {
		if _, err := os.Stat(filepath.Join(destDir, want)); err != nil {
			t.Errorf("expected %q extracted to dest root", want)
		}
	}
	// Everything outside the subtree is excluded.
	for _, unwanted := range []string{"README.md", "dev", "prod"} {
		if _, err := os.Stat(filepath.Join(destDir, unwanted)); err == nil {
			t.Errorf("%q should not be extracted when subtree is %q", unwanted, "prod/")
		}
	}
}

func TestDownloadAndExtractTarballEmptySubtreeExtractsAll(t *testing.T) {
	tarball := createTestTarball(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarball)
	}))
	defer server.Close()

	destDir := filepath.Join(t.TempDir(), "extract")
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if err := downloadAndExtractTarball(server.Client(), server.URL, destDir, "", true); err != nil {
		t.Fatalf("downloadAndExtractTarball() error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(destDir, "server.py")); err != nil {
		t.Error("server.py not extracted with empty subtree")
	}
}

func TestDownloadAndExtractTarballMissingSubtreeErrors(t *testing.T) {
	tarball := createSubtreeTarball(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(tarball)
	}))
	defer server.Close()

	destDir := filepath.Join(t.TempDir(), "extract")
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		t.Fatal(err)
	}

	err := downloadAndExtractTarball(server.Client(), server.URL, destDir, "nonexistent/", true)
	if err == nil {
		t.Fatal("expected error when subtree matches no archive entries")
	}
}

// createTestTarball creates a gzipped tarball matching GitHub's format.
func createTestTarball(t *testing.T, withPaxHeader ...bool) []byte {
	t.Helper()

	tmpFile := filepath.Join(t.TempDir(), "test.tar.gz")
	f, err := os.Create(filepath.Clean(tmpFile))
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	if len(withPaxHeader) > 0 && withPaxHeader[0] {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeXGlobalHeader,
			Name:     "pax_global_header",
			Size:     0,
		}); err != nil {
			t.Fatal(err)
		}
	}

	writeEntry := func(hdr *tar.Header, data []byte) {
		t.Helper()
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				t.Fatal(err)
			}
		}
	}

	writeEntry(&tar.Header{
		Name:     "ArmisSecurity-armis-appsec-mcp-abc1234/",
		Typeflag: tar.TypeDir,
		Mode:     0o755,
	}, nil)

	content := []byte("print('hello')\n")
	writeEntry(&tar.Header{
		Name:     "ArmisSecurity-armis-appsec-mcp-abc1234/server.py",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(content)),
	}, content)

	reqs := []byte("mcp[cli]==1.25.0\nhttpx==0.28.1\n")
	writeEntry(&tar.Header{
		Name:     "ArmisSecurity-armis-appsec-mcp-abc1234/requirements.txt",
		Typeflag: tar.TypeReg,
		Mode:     0o644,
		Size:     int64(len(reqs)),
	}, reqs)

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	buf, err := os.ReadFile(filepath.Clean(tmpFile))
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

func createTraversalTarball(t *testing.T) []byte {
	t.Helper()

	tmpFile := filepath.Join(t.TempDir(), "traversal.tar.gz")
	f, err := os.Create(filepath.Clean(tmpFile))
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	writeEntry := func(hdr *tar.Header, data []byte) {
		t.Helper()
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				t.Fatal(err)
			}
		}
	}

	prefix := "repo-abc1234/"

	writeEntry(&tar.Header{
		Name: prefix, Typeflag: tar.TypeDir, Mode: 0o755,
	}, nil)

	safe := []byte("safe content\n")
	writeEntry(&tar.Header{
		Name: prefix + "safe.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(safe)),
	}, safe)

	evil := []byte("escaped\n")
	writeEntry(&tar.Header{
		Name: prefix + "../../escaped.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(evil)),
	}, evil)

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	buf, err := os.ReadFile(filepath.Clean(tmpFile))
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

func TestGitHubRateLimitError(t *testing.T) {
	reset := time.Date(2026, 12, 17, 14, 5, 0, 0, time.Local)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	pi := &PluginInstaller{httpClient: server.Client(), releasesURL: server.URL, skipURLValidation: true}
	_, err := pi.fetchLatestRelease()
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"rate limit", "resets at 14:05", EnvMCPVersion} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestGitHubForbiddenWithoutRateLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "42")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	pi := &PluginInstaller{httpClient: server.Client(), releasesURL: server.URL, skipURLValidation: true}
	_, err := pi.fetchLatestRelease()
	if err == nil || strings.Contains(err.Error(), "rate limit") || !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("err = %v, want a plain HTTP 403", err)
	}
}
