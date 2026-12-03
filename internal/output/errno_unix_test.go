//go:build !windows

package output

import (
	"bytes"
	"io/fs"
	"os"
	"syscall"
	"testing"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

// macOS answers fsync on a pipe with EBADF, Linux with EINVAL: stdout piped
// into another command is no cause for a warning.
func TestIsSyncNotSupported(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EBADF, syscall.EINVAL, syscall.ENOTTY, syscall.ENOTSUP} {
		if err := (&fs.PathError{Op: "sync", Path: "/dev/stdout", Err: errno}); !isSyncNotSupported(err) {
			t.Errorf("%v: want it read as sync not supported", err)
		}
	}
	if isSyncNotSupported(&fs.PathError{Op: "sync", Path: "/dev/stdout", Err: syscall.EIO}) {
		t.Error("EIO is a real failure to flush")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close() //nolint:errcheck // test pipe
	defer w.Close() //nolint:errcheck // test pipe
	if err := w.Sync(); err != nil && !isSyncNotSupported(err) {
		t.Errorf("syncing a pipe: %v, want it read as sync not supported", err)
	}
}

func TestCheckExit_APipedStdoutDoesNotWarn(t *testing.T) {
	originalStdoutSyncer, originalStderrWriter := stdoutSyncer, stderrWriter
	t.Cleanup(func() { stdoutSyncer, stderrWriter = originalStdoutSyncer, originalStderrWriter })
	stdoutSyncer = func() error {
		return &fs.PathError{Op: "sync", Path: "/dev/stdout", Err: syscall.EBADF}
	}
	var stderr bytes.Buffer
	stderrWriter = &stderr

	result := &model.ScanResult{Findings: []model.Finding{{Severity: model.SeverityCritical}}}
	if err := CheckExit(result, []string{"CRITICAL"}, 1); err == nil {
		t.Error("CheckExit should still fail the gate")
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want no warning", stderr.String())
	}
}
