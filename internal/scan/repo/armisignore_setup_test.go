package repo

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/scan/testhelpers"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test path
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// summary is what a scan of dir tells a project setup of its .armisignore.
func summary(t *testing.T, dir string) IgnoreSummary {
	t.Helper()
	plan, err := (&Scanner{}).planUpload(dir, false)
	if err != nil {
		t.Fatalf("planUpload: %v", err)
	}
	return plan.ignore
}

func TestPlanUpload_SummarizesTheRootArmisignore(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\n")
	if got := summary(t, dir); got.Root != dir || got.RootFile || got.Entries != nil {
		t.Errorf("no file: summary = %+v", got)
	}

	// Path patterns and directives in file order, as the loader reads them;
	// comments, blank lines, malformed directives and the nested files' lines
	// are none of them.
	writeFile(t, dir, ".armisignore", "# a comment\n  vendor/  \nseverity:low\n\ncwe:CWE-79 -- legacy\n"+
		"severity:URGENT\nrule:G304\ncategory:License\r\n!vendor/keep.go")
	writeFile(t, dir, filepath.Join("sub", ".armisignore"), "tmp/\n")
	got := summary(t, dir)
	want := []IgnoreEntry{
		{Index: 1, Value: "vendor/", Line: "  vendor/  "},
		{Index: 2, Type: DirectiveSeverity, Value: "LOW", Line: "severity:low"},
		{Index: 4, Type: DirectiveCWE, Value: "79", Line: "cwe:CWE-79 -- legacy"},
		{Index: 6, Type: DirectiveRule, Value: "G304", Line: "rule:G304"},
		{Index: 7, Type: DirectiveCategory, Value: "license", Line: "category:License"},
		{Index: 8, Value: "!vendor/keep.go", Line: "!vendor/keep.go"},
	}
	if !got.RootFile || !slices.Equal(got.Entries, want) {
		t.Errorf("entries =\n%+v\nwant\n%+v", got.Entries, want)
	}
}

// What the loader doesn't apply is not an entry: lines past its limit, and
// directives past the most it keeps of a type.
func TestPlanUpload_SummaryStopsWhereTheLoaderDoes(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := 0; i < maxDirectivesPerType+5; i++ {
		fmt.Fprintf(&b, "cwe:%d\n", i+1)
	}
	for b.Len() > 0 && strings.Count(b.String(), "\n") < maxIgnoreFileLines {
		b.WriteString("a/\n")
	}
	b.WriteString("past-the-limit/\n")
	writeFile(t, dir, ".armisignore", b.String())

	cwes, paths := 0, 0
	for _, e := range summary(t, dir).Entries {
		switch {
		case e.Type == DirectiveCWE:
			cwes++
		case e.Value == "past-the-limit/":
			t.Error("a line past the loader's limit is an entry")
		default:
			paths++
		}
	}
	if cwes != maxDirectivesPerType || paths != maxIgnoreFileLines-maxDirectivesPerType-5 {
		t.Errorf("%d CWEs and %d paths", cwes, paths)
	}
}

func TestWriteArmisignoreEdit(t *testing.T) {
	block := []string{"# armis-cli project setup: p, d", "dist/", "severity:LOW", "# end armis-cli project setup"}
	path := func(dir string) string { return filepath.Join(dir, ".armisignore") }

	t.Run("creates the file", func(t *testing.T) {
		dir := t.TempDir()
		created, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{Append: block})
		if err != nil || !created {
			t.Fatalf("created %v, err %v", created, err)
		}
		if got := readFile(t, path(dir)); got != strings.Join(block, "\n")+"\n" {
			t.Errorf("file = %q", got)
		}
	})

	t.Run("appends after a blank line, keeping every line", func(t *testing.T) {
		for _, existing := range []string{"node_modules/\n!keep.txt\n", "node_modules/\n!keep.txt"} {
			dir := t.TempDir()
			writeFile(t, dir, ".armisignore", existing)
			created, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{Append: block})
			if err != nil || created {
				t.Fatalf("created %v, err %v", created, err)
			}
			want := "node_modules/\n!keep.txt\n\n" + strings.Join(block, "\n") + "\n"
			if got := readFile(t, path(dir)); got != want {
				t.Errorf("from %q: file = %q, want %q", existing, got, want)
			}
		}
	})

	t.Run("comments lines out in place", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".armisignore", "vendor/\ncwe:79\n# keep me\ncwe:89\n")
		s := summary(t, dir)
		edit := ArmisignoreEdit{Replace: map[int]string{s.Entries[1].Index: "# removed: cwe:79"}, Append: block}
		if _, err := WriteArmisignoreEdit(s, edit); err != nil {
			t.Fatal(err)
		}
		want := "vendor/\n# removed: cwe:79\n# keep me\ncwe:89\n\n" + strings.Join(block, "\n") + "\n"
		if got := readFile(t, path(dir)); got != want {
			t.Errorf("file = %q, want %q", got, want)
		}
		// Only commenting out, nothing appended.
		dir = t.TempDir()
		writeFile(t, dir, ".armisignore", "vendor/\ncwe:79")
		if _, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{Replace: map[int]string{1: "# removed: cwe:79"}}); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path(dir)); got != "vendor/\n# removed: cwe:79" {
			t.Errorf("file = %q", got)
		}
	})

	t.Run("keeps the file's line ends and byte order mark", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".armisignore", "\xEF\xBB\xBFcwe:79\r\nvendor/\r\n")
		s := summary(t, dir)
		if s.Entries[0].Line != "cwe:79" {
			t.Fatalf("entries = %+v", s.Entries)
		}
		if _, err := WriteArmisignoreEdit(s, ArmisignoreEdit{Replace: map[int]string{0: "# removed: cwe:79"}, Append: []string{"a/", "b/"}}); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, path(dir)); got != "\xEF\xBB\xBF# removed: cwe:79\r\nvendor/\r\n\r\na/\r\nb/\r\n" {
			t.Errorf("file = %q", got)
		}
	})

	t.Run("keeps the file's permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no POSIX permissions")
		}
		dir := t.TempDir()
		writeFile(t, dir, ".armisignore", "vendor/\n")
		// A repository file's usual mode, which a temporary file doesn't have.
		if err := os.Chmod(path(dir), 0o644); err != nil { //nolint:gosec // a test repository file
			t.Fatal(err)
		}
		if _, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{Append: block}); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path(dir)); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("mode = %v, err %v", info.Mode(), err)
		}
		if leftovers, _ := filepath.Glob(filepath.Join(dir, ".armisignore-*")); len(leftovers) != 0 {
			t.Errorf("temporary files left: %q", leftovers)
		}
	})

	t.Run("refuses a file that changed since the scan read it", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".armisignore", "vendor/\ncwe:79\n")
		s := summary(t, dir)
		writeFile(t, dir, ".armisignore", "cwe:79\nvendor/\n")
		if _, err := WriteArmisignoreEdit(s, ArmisignoreEdit{Replace: map[int]string{1: "# removed: cwe:79"}}); !errors.Is(err, ErrArmisignoreChanged) {
			t.Errorf("err = %v, want ErrArmisignoreChanged", err)
		}
		if got := readFile(t, path(dir)); got != "cwe:79\nvendor/\n" {
			t.Errorf("the file changed: %q", got)
		}
		// Created, or deleted, since.
		dir = t.TempDir()
		s = summary(t, dir)
		writeFile(t, dir, ".armisignore", "mine/\n")
		if _, err := WriteArmisignoreEdit(s, ArmisignoreEdit{Append: block}); !errors.Is(err, ErrArmisignoreChanged) {
			t.Errorf("created since: err = %v", err)
		}
		s = summary(t, dir)
		if err := os.Remove(path(dir)); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteArmisignoreEdit(s, ArmisignoreEdit{Append: block}); !errors.Is(err, ErrArmisignoreChanged) {
			t.Errorf("deleted since: err = %v", err)
		}
	})

	t.Run("nothing to write writes nothing", func(t *testing.T) {
		dir := t.TempDir()
		if created, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{}); err != nil || created {
			t.Fatalf("created %v, err %v", created, err)
		}
		if _, err := os.Stat(path(dir)); !os.IsNotExist(err) {
			t.Errorf("a file was created: %v", err)
		}
	})

	t.Run("refuses a symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "elsewhere")
		writeFile(t, filepath.Dir(target), filepath.Base(target), "x/\n")
		if err := os.Symlink(target, path(dir)); err != nil {
			t.Skipf("no symlinks here: %v", err)
		}
		s := IgnoreSummary{Root: dir, RootFile: true}
		if _, err := WriteArmisignoreEdit(s, ArmisignoreEdit{Append: block}); err == nil {
			t.Error("a symlinked .armisignore must be refused")
		}
		if got := readFile(t, target); got != "x/\n" {
			t.Errorf("the link's target changed: %q", got)
		}
	})

	t.Run("a folder named .armisignore scans, and is never written over", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, filepath.Join(".armisignore", "notes.txt"), "x\n")
		s := summary(t, dir)
		if s.RootFile || s.Entries != nil {
			t.Errorf("summary = %+v", s)
		}
		if _, err := WriteArmisignoreEdit(s, ArmisignoreEdit{Append: block}); err == nil ||
			!strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("refuses to pass the line limit", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".armisignore", strings.Repeat("a/\n", maxIgnoreFileLines-2))
		if _, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{Append: block}); err == nil {
			t.Error("expected an error past the line limit")
		}
		if got := countLines([]byte(readFile(t, path(dir)))); got != maxIgnoreFileLines-2 {
			t.Errorf("the file changed: %d lines", got)
		}
	})

	t.Run("refuses a line the file doesn't have", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, ".armisignore", "a/\n")
		if _, err := WriteArmisignoreEdit(summary(t, dir), ArmisignoreEdit{Replace: map[int]string{1: "# x"}}); err == nil {
			t.Error("expected an error for line 2 of a one-line file")
		}
	})
}

// uploadedNames are the file names in the archive a test S3 upload carries.
func uploadedNames(t *testing.T, r *http.Request) []string {
	t.Helper()
	mr, err := r.MultipartReader()
	if err != nil {
		t.Errorf("multipart: %v", err)
		return nil
	}
	var names []string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Errorf("multipart part: %v", err)
			return names
		}
		if part.FormName() != "file" {
			continue
		}
		gz, err := gzip.NewReader(part)
		if err != nil {
			t.Errorf("gzip: %v", err)
			return names
		}
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Errorf("tar: %v", err)
				return names
			}
			names = append(names, hdr.Name)
		}
	}
}

// A first-time setup writes the root .armisignore from the resolver: the scan
// reloads it, so the new excludes already keep their files out of this upload.
func TestScan_ReloadsTheArmisignoreASetupWrote(t *testing.T) {
	t.Setenv("ARMIS_HISTORY_DIR", t.TempDir())
	var mu sync.Mutex
	var uploaded []string
	srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/api/v1/ingest/presigned-url"):
			testutil.JSONResponse(t, w, http.StatusOK, model.PresignedUploadResponse{
				ScanID:       testScanID,
				PresignedURL: testhelpers.SchemeFromRequest(r) + "://" + r.Host + "/_s3/upload",
				Fields:       map[string]string{"key": "k", "policy": "p", "x-amz-signature": "s"},
			})
		case strings.HasPrefix(r.URL.Path, "/_s3/"):
			names := uploadedNames(t, r)
			mu.Lock()
			uploaded = names
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case strings.Contains(r.URL.Path, "/api/v1/ingest/scan"):
			testutil.JSONResponse(t, w, http.StatusOK, model.IngestUploadResponse{ScanID: testScanID, ScanStatus: "INITIATED"})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	dir := t.TempDir()
	writeFile(t, dir, "main.go", "package main\n")
	writeFile(t, dir, filepath.Join("secret", "keys.txt"), "nothing to see\n")
	writeFile(t, dir, filepath.Join("docs", "notes.md"), "notes\n")
	writeFile(t, dir, ".armisignore", "docs/\ncwe:79\n")

	var seen IgnoreSummary
	resolve := func(_ context.Context, ignore IgnoreSummary) (string, string, bool, error) {
		seen = ignore
		// Comment docs/ out, and exclude secret/.
		_, err := WriteArmisignoreEdit(ignore, ArmisignoreEdit{
			Replace: map[int]string{0: "# removed: docs/"}, Append: []string{"secret/", "severity:LOW"}})
		return resolvedProjectID, "cli_dev", true, err
	}
	if _, err := newProjectTestScanner(t, srv.URL).WithAsync().WithProjectResolver(resolve).Scan(context.Background(), dir); err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if seen.Root != dir || !seen.RootFile || len(seen.Entries) != 2 {
		t.Errorf("the resolver saw %+v, want the folder's .armisignore", seen)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(uploaded, "main.go") || !slices.Contains(uploaded, filepath.ToSlash(filepath.Join("docs", "notes.md"))) ||
		slices.ContainsFunc(uploaded, func(n string) bool { return strings.HasPrefix(n, "secret") }) {
		t.Errorf("uploaded %q: want main.go and docs/, and nothing under secret/", uploaded)
	}

	// The reloaded plan also carries the new directive.
	plan, err := (&Scanner{}).planUpload(dir, false)
	if err != nil || plan.suppressionConfig == nil || len(plan.suppressionConfig.Severities) != 1 {
		t.Errorf("reloaded suppression config = %+v, err %v", plan.suppressionConfig, err)
	}
}

// The edit reads the file it checked: one swapped in after the check, even
// with the same content, is refused as changed.
func TestReadCheckedArmisignore_RefusesASwappedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".armisignore")
	writeFile(t, dir, ".armisignore", "dist/\n")
	checked, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := readCheckedArmisignore(path, checked); err != nil || string(data) != "dist/\n" {
		t.Fatalf("the checked file: %q, %v", data, err)
	}

	writeFile(t, dir, "swap", "dist/\n")
	if err := os.Rename(filepath.Join(dir, "swap"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := readCheckedArmisignore(path, checked); !errors.Is(err, ErrArmisignoreChanged) {
		t.Errorf("a swapped file: err = %v, want ErrArmisignoreChanged", err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := readCheckedArmisignore(path, checked); !errors.Is(err, ErrArmisignoreChanged) {
		t.Errorf("a removed file: err = %v, want ErrArmisignoreChanged", err)
	}
}

// A UTF-16 .armisignore, as Windows PowerShell 5.1 writes with >, is ignored
// with a warning, and the setup leaves it untouched.
func TestAUTF16ArmisignoreIsIgnoredAndNeverEdited(t *testing.T) {
	dir := t.TempDir()
	utf16 := []byte{0xff, 0xfe, 'v', 0, 'e', 0, 'n', 0, 'd', 0, 'o', 0, 'r', 0, '/', 0, '\n', 0}
	path := filepath.Join(dir, ".armisignore")
	if err := os.WriteFile(path, utf16, 0o600); err != nil {
		t.Fatal(err)
	}

	patterns, directives, warnings, err := parseArmisIgnoreFile(path, dir, true)
	if err != nil || len(patterns) != 0 || len(directives) != 0 || len(warnings) != 1 ||
		!strings.Contains(warnings[0], "save it as UTF-8") {
		t.Errorf("parse: %d patterns, %d directives, warnings %q, err %v", len(patterns), len(directives), warnings, err)
	}

	summary := summarizeIgnore(dir)
	if !summary.RootFile || !summary.NotText || len(summary.Entries) != 0 {
		t.Errorf("summary = %+v, want a root file that isn't text, with no entries", summary)
	}
	if _, err := WriteArmisignoreEdit(summary, ArmisignoreEdit{Append: []string{"cwe:79"}}); !errors.Is(err, ErrArmisignoreNotText) {
		t.Errorf("edit: err = %v, want ErrArmisignoreNotText", err)
	}
	if got := readFile(t, path); got != string(utf16) {
		t.Error("the UTF-16 file was changed")
	}
}

// CheckArmisignoreEdit refuses what WriteArmisignoreEdit would, without
// writing, so a setup can refuse before it creates the project.
func TestCheckArmisignoreEdit_RefusesWhatTheWriteWouldWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	full := strings.Repeat("# note\n", maxIgnoreFileLines-2)
	writeFile(t, dir, ".armisignore", full)
	summary := summarizeIgnore(dir)
	edit := ArmisignoreEdit{Append: []string{"# armis-cli project setup: p, d", "dist/", "cwe:79", "# end"}}

	if err := CheckArmisignoreEdit(summary, edit); err == nil || !strings.Contains(err.Error(), "lines") {
		t.Errorf("an edit past the line limit: err = %v, want the limit", err)
	}
	if got := readFile(t, filepath.Join(dir, ".armisignore")); got != full {
		t.Error("the check wrote the file")
	}
	if err := CheckArmisignoreEdit(summary, ArmisignoreEdit{}); err != nil {
		t.Errorf("an empty edit: %v", err)
	}

	small := t.TempDir()
	writeFile(t, small, ".armisignore", "vendor/\n")
	if err := CheckArmisignoreEdit(summarizeIgnore(small), edit); err != nil {
		t.Errorf("an edit that fits: %v", err)
	}
}
