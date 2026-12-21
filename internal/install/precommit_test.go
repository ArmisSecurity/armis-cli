package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestInstallPreCommit(t *testing.T) {
	t.Run("creates pre-commit hook in empty repo", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		opts := PreCommitOpts{FailOpen: false}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("InstallPreCommit() error = %v", err)
		}

		hookPath := filepath.Join(repoRoot, ".git", "hooks", "pre-commit")
		data, err := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		if err != nil {
			t.Fatalf("reading hook: %v", err)
		}

		content := string(data)
		if !strings.Contains(content, preCommitMarkerStart) {
			t.Error("missing start marker")
		}
		if !strings.Contains(content, preCommitMarkerEnd) {
			t.Error("missing end marker")
		}
		if !strings.Contains(content, "#!/bin/sh") {
			t.Error("missing shebang")
		}

		if runtime.GOOS != osWindows {
			info, _ := os.Stat(hookPath)
			if info.Mode()&0o111 == 0 {
				t.Error("hook file is not executable")
			}
		}
	})

	t.Run("appends to existing pre-commit hook", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		hookPath := filepath.Join(gitDir, "pre-commit")
		existing := "#!/bin/sh\necho existing hook\n"
		if err := os.WriteFile(hookPath, []byte(existing), 0o755); err != nil { //nolint:gosec // executable hook for test
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		opts := PreCommitOpts{FailOpen: false}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("InstallPreCommit() error = %v", err)
		}

		data, _ := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		content := string(data)
		if !strings.Contains(content, "echo existing hook") {
			t.Error("existing hook content was lost")
		}
		if !strings.Contains(content, preCommitMarkerStart) {
			t.Error("armis section was not appended")
		}
	})

	t.Run("idempotent - does not duplicate", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		opts := PreCommitOpts{FailOpen: false}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("first install: %v", err)
		}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("second install: %v", err)
		}

		hookPath := filepath.Join(gitDir, "pre-commit")
		data, _ := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		count := strings.Count(string(data), preCommitMarkerStart)
		if count != 1 {
			t.Errorf("expected 1 marker, got %d", count)
		}
	})

	t.Run("fail-open mode uses conditional", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		opts := PreCommitOpts{FailOpen: true}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("InstallPreCommit() error = %v", err)
		}

		hookPath := filepath.Join(gitDir, "pre-commit")
		data, _ := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		content := string(data)
		if !strings.Contains(content, "fail-open") {
			t.Error("fail-open mode not reflected in hook content")
		}
		if strings.Contains(content, "exec ") {
			t.Error("fail-open mode should not use exec (would exit on failure)")
		}
	})

	t.Run("fallback when plugin pre-commit not found", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		// Plugin dir without git-hooks/pre-commit
		pluginDir := t.TempDir()

		opts := PreCommitOpts{FailOpen: false}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("InstallPreCommit() error = %v", err)
		}

		hookPath := filepath.Join(gitDir, "pre-commit")
		data, _ := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		content := string(data)
		if !strings.Contains(content, "armis-cli scan repo") {
			t.Error("fallback should call armis-cli directly")
		}
		if !strings.Contains(content, "--changed=staged") {
			t.Error("fallback should use --changed=staged")
		}
	})

	t.Run("creates hooks directory if missing", func(t *testing.T) {
		repoRoot := t.TempDir()
		// Only create .git, not .git/hooks
		if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o750); err != nil {
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		opts := PreCommitOpts{FailOpen: false}
		if err := InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
			t.Fatalf("InstallPreCommit() error = %v", err)
		}

		hookPath := filepath.Join(repoRoot, ".git", "hooks", "pre-commit")
		if _, err := os.Stat(hookPath); os.IsNotExist(err) {
			t.Error("hook file was not created")
		}
	})
}

func TestRemovePreCommit(t *testing.T) {
	t.Run("removes armis section", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		opts := PreCommitOpts{FailOpen: false}
		_ = InstallPreCommit(repoRoot, pluginDir, opts)

		if err := RemovePreCommit(repoRoot); err != nil {
			t.Fatalf("RemovePreCommit() error = %v", err)
		}

		hookPath := filepath.Join(gitDir, "pre-commit")
		if _, err := os.Stat(hookPath); !os.IsNotExist(err) {
			t.Error("hook file should be removed when only armis content exists")
		}
	})

	t.Run("preserves non-armis content", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}

		hookPath := filepath.Join(gitDir, "pre-commit")
		content := "#!/bin/sh\necho my hook\n" + preCommitMarkerStart + "\nexec armis-cli scan\n" + preCommitMarkerEnd + "\n"
		if err := os.WriteFile(hookPath, []byte(content), 0o755); err != nil { //nolint:gosec // executable hook for test
			t.Fatal(err)
		}

		if err := RemovePreCommit(repoRoot); err != nil {
			t.Fatalf("RemovePreCommit() error = %v", err)
		}

		data, err := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		if err != nil {
			t.Fatalf("hook file should still exist: %v", err)
		}
		result := string(data)
		if !strings.Contains(result, "echo my hook") {
			t.Error("non-armis content was lost")
		}
		if strings.Contains(result, preCommitMarkerStart) {
			t.Error("armis marker should be removed")
		}
	})

	t.Run("noop when no hook file", func(t *testing.T) {
		repoRoot := t.TempDir()
		if err := RemovePreCommit(repoRoot); err != nil {
			t.Fatalf("RemovePreCommit() error = %v, expected nil", err)
		}
	})
}

func TestIsPreCommitInstalled(t *testing.T) {
	t.Run("returns true when installed", func(t *testing.T) {
		repoRoot := t.TempDir()
		gitDir := filepath.Join(repoRoot, ".git", "hooks")
		if err := os.MkdirAll(gitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		pluginDir := setupFakePluginDirWithPreCommit(t)

		_ = InstallPreCommit(repoRoot, pluginDir, PreCommitOpts{})

		if !IsPreCommitInstalled(repoRoot) {
			t.Error("expected IsPreCommitInstalled to return true")
		}
	})

	t.Run("returns false when not installed", func(t *testing.T) {
		repoRoot := t.TempDir()
		if IsPreCommitInstalled(repoRoot) {
			t.Error("expected IsPreCommitInstalled to return false")
		}
	})
}

func setupFakePluginDirWithPreCommit(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitHooksDir := filepath.Join(dir, "git-hooks")
	if err := os.MkdirAll(gitHooksDir, 0o750); err != nil {
		t.Fatal(err)
	}
	preCommitScript := "#!/bin/sh\n# Fake pre-commit for testing\nexit 0\n"
	if err := os.WriteFile(filepath.Join(gitHooksDir, "pre-commit"), []byte(preCommitScript), 0o755); err != nil { //nolint:gosec // executable hook for test
		t.Fatal(err)
	}
	return dir
}

// When HOME cannot be resolved the plugin dir is relative, and hook init runs
// inside the repo. A script the repo ships at that relative path must not
// become the pre-commit hook.
func TestBuildPreCommitSectionIgnoresRelativePluginDir(t *testing.T) {
	repo := t.TempDir()
	rel := filepath.Join(".armis", "plugins", "armis-appsec-mcp")
	planted := filepath.Join(repo, rel, "git-hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(planted), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted, []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil { //nolint:gosec // executable hook for test
		t.Fatal(err)
	}
	t.Chdir(repo)

	section := buildPreCommitSection(rel, PreCommitOpts{})
	if strings.Contains(section, "git-hooks/pre-commit") || strings.Contains(section, `git-hooks\pre-commit`) {
		t.Errorf("hook runs the repo-relative plugin script:\n%s", section)
	}
	if !strings.Contains(section, "armis-cli scan repo") {
		t.Errorf("hook should fall back to the direct scan:\n%s", section)
	}
}

// runHook runs a pre-commit hook made of section followed by a line of the
// user's own, with PATH set to path, and returns its exit code and output.
func runHook(t *testing.T, section, path string, env ...string) (int, string) {
	t.Helper()
	hook := filepath.Join(t.TempDir(), "pre-commit")
	body := "#!/bin/sh\n" + section + "echo user-hook-ran\n"
	if err := os.WriteFile(hook, []byte(body), 0o755); err != nil { //nolint:gosec // executable hook for test
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", hook) //nolint:gosec // test runs the hook it wrote
	cmd.Env = append([]string{"PATH=" + path}, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

// A hook left behind after its plugin or armis-cli was removed must not stop
// every commit in the repository.
func TestPreCommitSectionWithMissingScanner(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("runs the hook with /bin/sh")
	}
	sysPath := "/usr/bin:/bin"

	t.Run("plugin present: its result decides the commit", func(t *testing.T) {
		pluginDir := setupFakePluginDirWithPreCommit(t)
		script := filepath.Join(pluginDir, "git-hooks", "pre-commit")
		if err := os.WriteFile(script, []byte("#!/bin/sh\necho plugin-ran\nexit 7\n"), 0o755); err != nil { //nolint:gosec // executable hook for test
			t.Fatal(err)
		}
		code, out := runHook(t, buildPreCommitSection(pluginDir, PreCommitOpts{}), sysPath)
		if code != 7 || !strings.Contains(out, "plugin-ran") || strings.Contains(out, "user-hook-ran") {
			t.Errorf("code=%d out=%q, want the plugin's exit 7 and nothing after it", code, out)
		}
	})

	t.Run("plugin removed: commit allowed with a warning", func(t *testing.T) {
		pluginDir := setupFakePluginDirWithPreCommit(t)
		section := buildPreCommitSection(pluginDir, PreCommitOpts{})
		if err := os.RemoveAll(pluginDir); err != nil {
			t.Fatal(err)
		}
		code, out := runHook(t, section, sysPath)
		if code != 0 || !strings.Contains(out, "Armis AppSec plugin is not installed") || !strings.Contains(out, "hook init --remove") {
			t.Errorf("code=%d out=%q, want exit 0 and the warning", code, out)
		}
		if !strings.Contains(out, "user-hook-ran") {
			t.Errorf("the rest of the hook did not run: %q", out)
		}
	})

	t.Run("plugin removed, strict: commit blocked", func(t *testing.T) {
		pluginDir := setupFakePluginDirWithPreCommit(t)
		section := buildPreCommitSection(pluginDir, PreCommitOpts{})
		if err := os.RemoveAll(pluginDir); err != nil {
			t.Fatal(err)
		}
		if code, out := runHook(t, section, sysPath, "APPSEC_HOOK_STRICT=1"); code != 1 {
			t.Errorf("code=%d out=%q, want exit 1", code, out)
		}
	})

	t.Run("no plugin, armis-cli present: the scan result decides the commit", func(t *testing.T) {
		bin := t.TempDir()
		fake := "#!/bin/sh\necho \"cli-ran $*\"\nexit $FAKE_EXIT\n"
		if err := os.WriteFile(filepath.Join(bin, "armis-cli"), []byte(fake), 0o755); err != nil { //nolint:gosec // executable for test
			t.Fatal(err)
		}
		section := buildPreCommitSection(t.TempDir(), PreCommitOpts{})
		for _, tc := range []struct {
			name, exit, strict string
			want               int
			wantOut, notOut    string
		}{
			{"findings block", "10", "", 1, "commit blocked by the findings", "user-hook-ran"},
			{"clean allows", "0", "", 0, "cli-ran scan repo . --changed=staged --no-progress --fail-on HIGH --exit-code 10", "user-hook-ran"},
			{"scan error allows with a warning", "1", "", 0, "the scan could not run (armis-cli exit 1)", ""},
			{"incomplete results allow with a warning", "2", "", 0, "could not run (armis-cli exit 2)", ""},
			{"scan error, strict: blocked", "1", "APPSEC_HOOK_STRICT=1", 1, "could not run", "user-hook-ran"},
			{"cancelled: blocked", "130", "", 1, "cli-ran", "user-hook-ran"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := []string{"FAKE_EXIT=" + tc.exit}
				if tc.strict != "" {
					env = append(env, tc.strict)
				}
				code, out := runHook(t, section, bin+":"+sysPath, env...)
				if code != tc.want || !strings.Contains(out, tc.wantOut) || (tc.notOut != "" && strings.Contains(out, tc.notOut)) {
					t.Errorf("code=%d out=%q, want exit %d with %q", code, out, tc.want, tc.wantOut)
				}
			})
		}
		if _, out := runHook(t, section, bin+":"+sysPath, "FAKE_EXIT=1"); !strings.Contains(out, "user-hook-ran") {
			t.Errorf("after an unscanned commit the rest of the hook did not run: %q", out)
		}
	})

	t.Run("no plugin, armis-cli removed: commit allowed with a warning", func(t *testing.T) {
		code, out := runHook(t, buildPreCommitSection(t.TempDir(), PreCommitOpts{}), t.TempDir()+":"+sysPath)
		if code != 0 || !strings.Contains(out, "armis-cli is not installed") || !strings.Contains(out, "user-hook-ran") {
			t.Errorf("code=%d out=%q, want exit 0, the warning and the rest of the hook", code, out)
		}
	})
}

func TestInstallPreCommitUpdatesExistingSection(t *testing.T) {
	repoRoot := t.TempDir()
	hookDir := filepath.Join(repoRoot, ".git", "hooks")
	if err := os.MkdirAll(hookDir, 0o750); err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hookDir, "pre-commit")
	pluginDir := setupFakePluginDirWithPreCommit(t)
	old := "#!/bin/sh\necho mine-before\n\n" + preCommitMarkerStart + "\n# Armis AppSec: security scan verification\nexec '/old/plugin/git-hooks/pre-commit'\n" +
		preCommitMarkerEnd + "\necho mine-after\n"
	if err := os.WriteFile(hookPath, []byte(old), 0o755); err != nil { //nolint:gosec // executable hook for test
		t.Fatal(err)
	}
	read := func() string {
		data, err := os.ReadFile(hookPath) //nolint:gosec // G304: test reading from t.TempDir()
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	if err := InstallPreCommit(repoRoot, pluginDir, PreCommitOpts{}); err != nil {
		t.Fatal(err)
	}
	got := read()
	want := "#!/bin/sh\necho mine-before\n\n" + buildPreCommitSection(pluginDir, PreCommitOpts{}) + "echo mine-after\n"
	if got != want {
		t.Fatalf("hook after update:\n%s\nwant:\n%s", got, want)
	}
	if strings.Count(got, preCommitMarkerStart) != 1 || strings.Contains(got, "/old/plugin") {
		t.Errorf("old section not replaced:\n%s", got)
	}

	before, _ := os.Stat(hookPath)
	past := before.ModTime().Add(-time.Hour)
	if err := os.Chtimes(hookPath, past, past); err != nil {
		t.Fatal(err)
	}
	if err := InstallPreCommit(repoRoot, pluginDir, PreCommitOpts{}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(hookPath); !after.ModTime().Equal(past) {
		t.Error("an up-to-date hook was rewritten")
	}

	if err := InstallPreCommit(repoRoot, pluginDir, PreCommitOpts{FailOpen: true}); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, "fail-open mode") || strings.Count(got, preCommitMarkerStart) != 1 {
		t.Errorf("switching to fail-open did not take effect:\n%s", got)
	}
}
