package repo

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// IgnoreSummary is what a scan's root .armisignore holds, for a first-time
// project setup to start from and to change.
type IgnoreSummary struct {
	// Root is the scanned folder (absolute), where the root .armisignore is.
	Root string
	// RootFile: the root .armisignore exists.
	RootFile bool
	// Entries are its path patterns and directives, in file order, as the
	// scan applies them: within the loader's limits of lines and of
	// directives of each type.
	Entries []IgnoreEntry
	// rootData is the file as it was read: WriteArmisignoreEdit refuses a
	// file that has changed since.
	rootData []byte
	// NotText: the root .armisignore holds NUL bytes, as a UTF-16 file does,
	// so the loader ignores it and WriteArmisignoreEdit won't edit it.
	NotText bool
}

// IgnoreEntry is a path pattern or a directive of the root .armisignore.
type IgnoreEntry struct {
	// Index is the line's index in the file (from 0, after a byte order mark).
	Index int
	// Type is the directive's type, or "" for a path pattern.
	Type DirectiveType
	// Value is the pattern as the loader reads it (trimmed), or the
	// directive's normalized value.
	Value string
	// Line is the line as the file holds it, without its line end.
	Line string
}

// summarizeIgnore describes root's .armisignore. The loader has already
// checked it, and warned of what it holds, so this reads it quietly. One it
// can't read (a folder of that name, which the loader skips) is described as
// none; WriteArmisignoreEdit then refuses to write over it.
func summarizeIgnore(root string) IgnoreSummary {
	s := IgnoreSummary{Root: root}
	data, err := readRootArmisignore(root)
	if err != nil || data == nil {
		return s
	}
	s.RootFile, s.rootData = true, data
	if !isText(data) {
		s.NotText = true
		return s
	}

	perType := map[DirectiveType]int{}
	for i, line := range armisignoreLines(data) {
		if i >= maxIgnoreFileLines {
			break
		}
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !hasDirectivePrefix(trimmed) {
			s.Entries = append(s.Entries, IgnoreEntry{Index: i, Value: trimmed, Line: line})
			continue
		}
		d, ok, _ := parseDirectiveLine(trimmed)
		// As SuppressionConfig.Add, the loader applies at most
		// maxDirectivesPerType directives of each type.
		if !ok || perType[d.Type] >= maxDirectivesPerType {
			continue
		}
		perType[d.Type]++
		s.Entries = append(s.Entries, IgnoreEntry{Index: i, Type: d.Type, Value: d.Value, Line: line})
	}
	return s
}

// ErrArmisignoreNotText is a root .armisignore that isn't UTF-8 text.
var ErrArmisignoreNotText = errors.New(".armisignore is not UTF-8 text (it holds NUL bytes, as a UTF-16 file " +
	"does): save it as UTF-8")

// isText reports whether data can be an .armisignore: text holds no NUL
// byte, which every UTF-16 file (as Windows PowerShell 5.1 writes with >)
// does.
func isText(data []byte) bool {
	return bytes.IndexByte(data, 0) < 0
}

// armisignoreLines splits an .armisignore into its lines, as the loader does:
// after a byte order mark, on line ends, a last one ending the last line.
func armisignoreLines(data []byte) []string {
	content := strings.TrimSuffix(string(bytes.TrimPrefix(data, utf8BOM)), "\n")
	return strings.Split(content, "\n")
}

// readRootArmisignore reads root's .armisignore, at most maxIgnoreFileSize
// bytes; nil (and no error) when there is none.
func readRootArmisignore(root string) ([]byte, error) {
	// armis:ignore cwe:73 reason:filepath.Join with the constant ".armisignore" name; root is the scanned folder, validated by SanitizePath and made absolute by Scan
	path := filepath.Join(filepath.Clean(root), ".armisignore")
	f, err := os.Open(path) // #nosec G304 - the constant file name in the scanned folder
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only file
	data, err := io.ReadAll(io.LimitReader(f, maxIgnoreFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxIgnoreFileSize {
		return nil, fmt.Errorf(".armisignore file too large (max %d bytes): %s", maxIgnoreFileSize, path)
	}
	return data, nil
}

// readCheckedArmisignore reads the .armisignore at path, refusing it when it
// is no longer the file checked describes: what is compared, and then
// replaced, is the file that was checked.
func readCheckedArmisignore(path string, checked os.FileInfo) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 - the constant file name in the scanned folder
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrArmisignoreChanged, path)
		}
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only file
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(checked, opened) {
		return nil, fmt.Errorf("%w: %s", ErrArmisignoreChanged, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxIgnoreFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxIgnoreFileSize {
		return nil, fmt.Errorf(".armisignore file too large (max %d bytes): %s", maxIgnoreFileSize, path)
	}
	return data, nil
}

// countLines counts data's lines, a last line without its line end included.
func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte("\n"))
	if !bytes.HasSuffix(data, []byte("\n")) {
		n++
	}
	return n
}

// ArmisignoreEdit is how a first-time project setup changes the root
// .armisignore a scan read: the lines it replaces, by their index (an
// IgnoreEntry's), with their new text, and the lines it appends.
type ArmisignoreEdit struct {
	Replace map[int]string
	Append  []string
}

// Empty reports whether the edit changes nothing.
func (e ArmisignoreEdit) Empty() bool {
	return len(e.Replace) == 0 && len(e.Append) == 0
}

// ErrArmisignoreChanged means the root .armisignore changed after the scan
// read it, so an edit planned on what it held no longer applies.
var ErrArmisignoreChanged = errors.New(".armisignore changed since the scan read it")

// WriteArmisignoreEdit applies edit to the root .armisignore that ignore
// describes, or creates the file with the lines to append. Every line it
// doesn't replace is kept, line ends and byte order mark included, and the
// appended lines come after a blank line. It reports whether it created the
// file.
//
// It refuses a file that changed since the scan read it, and, like the
// loader, a .armisignore that is a symlink or not a regular file, and a
// result past the loader's limits (maxIgnoreFileLines lines,
// maxIgnoreFileSize bytes). The file is replaced whole, so a failed write
// leaves it as it was.
func WriteArmisignoreEdit(ignore IgnoreSummary, edit ArmisignoreEdit) (created bool, err error) {
	if edit.Empty() {
		return false, nil
	}
	w, err := prepareArmisignoreEdit(ignore, edit)
	if err != nil {
		return false, err
	}
	if !w.exists {
		return true, createArmisignore(w.path, w.content)
	}
	return false, replaceArmisignore(w.path, w.perm, w.content)
}

// CheckArmisignoreEdit reports what would stop WriteArmisignoreEdit from
// writing edit now, without writing: so a setup can refuse before it
// creates anything, rather than leave the project and the file apart.
func CheckArmisignoreEdit(ignore IgnoreSummary, edit ArmisignoreEdit) error {
	if edit.Empty() {
		return nil
	}
	_, err := prepareArmisignoreEdit(ignore, edit)
	return err
}

// armisignoreWrite is an edit ready to write: the file's path and
// permissions, whether it exists, and its new content.
type armisignoreWrite struct {
	path    string
	perm    os.FileMode
	exists  bool
	content []byte
}

// prepareArmisignoreEdit checks the root .armisignore, as ignore describes
// it, against everything WriteArmisignoreEdit refuses, and applies edit.
func prepareArmisignoreEdit(ignore IgnoreSummary, edit ArmisignoreEdit) (*armisignoreWrite, error) {
	// armis:ignore cwe:73 reason:filepath.Join with the constant ".armisignore" name; Root is the scanned folder, validated by SanitizePath and made absolute by Scan
	path := filepath.Join(filepath.Clean(ignore.Root), ".armisignore")
	info, statErr := os.Lstat(path)
	switch {
	case statErr == nil && info.Mode()&os.ModeSymlink != 0:
		return nil, fmt.Errorf(".armisignore is a symlink (refused): %s", path)
	case statErr == nil && !info.Mode().IsRegular():
		return nil, fmt.Errorf(".armisignore is not a regular file: %s", path)
	case statErr != nil && !os.IsNotExist(statErr):
		return nil, statErr
	}
	exists := statErr == nil
	if exists != ignore.RootFile {
		return nil, fmt.Errorf("%w: %s", ErrArmisignoreChanged, path)
	}
	if ignore.NotText {
		return nil, fmt.Errorf("%w: %s", ErrArmisignoreNotText, path)
	}

	var data []byte
	if exists {
		var err error
		if data, err = readCheckedArmisignore(path, info); err != nil {
			return nil, err
		}
		if !bytes.Equal(data, ignore.rootData) {
			return nil, fmt.Errorf("%w: %s", ErrArmisignoreChanged, path)
		}
	}
	content, err := applyArmisignoreEdit(data, edit)
	if err != nil {
		return nil, err
	}
	if n := countLines(content); n > maxIgnoreFileLines {
		return nil, fmt.Errorf(".armisignore would have %d lines; the CLI reads at most %d", n, maxIgnoreFileLines)
	}
	if len(content) > maxIgnoreFileSize {
		return nil, fmt.Errorf(".armisignore would be larger than %d bytes", maxIgnoreFileSize)
	}
	w := &armisignoreWrite{path: path, exists: exists, content: content}
	if exists {
		w.perm = info.Mode().Perm()
	}
	return w, nil
}

// applyArmisignoreEdit is data with edit applied.
func applyArmisignoreEdit(data []byte, edit ArmisignoreEdit) ([]byte, error) {
	bom := bytes.HasPrefix(data, utf8BOM)
	body := string(bytes.TrimPrefix(data, utf8BOM))
	lines := strings.Split(body, "\n")
	// A file that ends its last line has an empty last element: no line.
	last := len(lines)
	if strings.HasSuffix(body, "\n") {
		last--
	}
	indexes := make([]int, 0, len(edit.Replace))
	for i := range edit.Replace {
		indexes = append(indexes, i)
	}
	sort.Ints(indexes)
	for _, i := range indexes {
		if i < 0 || i >= last {
			return nil, fmt.Errorf(".armisignore has no line %d to change", i+1)
		}
		cr := ""
		if strings.HasSuffix(lines[i], "\r") {
			cr = "\r"
		}
		lines[i] = edit.Replace[i] + cr
	}
	out := strings.Join(lines, "\n")

	if len(edit.Append) > 0 {
		eol := "\n"
		if strings.HasSuffix(lines[0], "\r") {
			eol = "\r\n"
		}
		if out != "" {
			if !strings.HasSuffix(out, "\n") {
				out += eol
			}
			out += eol
		}
		out += strings.Join(edit.Append, eol) + eol
	}
	if bom {
		out = string(utf8BOM) + out
	}
	return []byte(out), nil
}

// createArmisignore creates the file at path with content, as readable as a
// .gitignore; one created meanwhile is not overwritten.
func createArmisignore(path string, content []byte) error {
	// #nosec G302 G304 -- a repository file meant to be committed, as readable as .gitignore; the constant name in the scanned folder
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// replaceArmisignore replaces the file at path with content, keeping its
// permissions: the content goes to a temporary file in the same folder, which
// is then renamed over it, so the file is never left half written. The rename
// replaces the directory entry, and so never writes through a symlink put
// there meanwhile.
func replaceArmisignore(path string, perm os.FileMode, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".armisignore-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_, err = tmp.Write(content)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		// #nosec G302 -- the permissions the .armisignore already had
		err = os.Chmod(tmpPath, perm)
	}
	if err == nil {
		err = os.Rename(tmpPath, path)
	}
	if err != nil {
		_ = os.Remove(tmpPath)
	}
	return err
}
