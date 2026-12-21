package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/install"
	"github.com/ArmisSecurity/armis-cli/internal/netcheck"
)

func TestDoctorAuthCheckUsesTheServerHostAndReturnsTheTokenRegion(t *testing.T) {
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LocalAppData", t.TempDir())
	case "darwin":
		t.Setenv("HOME", t.TempDir())
	default:
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
	}
	origRegion := region
	region = "us1"
	t.Cleanup(func() { region = origRegion })

	var hint json.RawMessage
	jwt := createMockJWTWithRegion("customer-123", time.Now().Add(time.Hour).Unix(), "eu1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		hint = body["region"]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": jwt})
	}))
	defer server.Close()

	got, err := doctorAuthCheck(context.Background(), server.URL, "id", "secret")
	if err != nil {
		t.Fatalf("doctorAuthCheck() = %v", err)
	}
	if got != "eu1" {
		t.Errorf("region = %q, want the token's eu1", got)
	}
	if len(hint) != 0 && string(hint) != "null" {
		t.Errorf("sent region hint %s; the CLI's --region must not steer the check", hint)
	}
}

func TestMCPDoctorNetworkAlsoChecksTheServerHost(t *testing.T) {
	home := throwawayHome(t)
	pluginDir := filepath.Join(home, ".armis", "plugins", "armis-appsec-mcp")
	if err := install.WriteManifest(install.NewManifest(pluginDir, "1.4.2")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, ".env"), []byte("APPSEC_API_URL=https://eu.moose.armis.com/api/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARMIS_API_URL", "")
	origRegion := region
	region = ""
	t.Cleanup(func() { region = origRegion })

	var checked []string
	orig := mcpDoctorNetCheck
	mcpDoctorNetCheck = func(_ context.Context, o netcheck.Options) bool {
		checked = append(checked, o.BaseURL)
		return true
	}
	t.Cleanup(func() { mcpDoctorNetCheck = orig })

	mcpDoctorCmd.SetErr(io.Discard)
	t.Cleanup(func() { mcpDoctorCmd.SetErr(nil) })
	if err := runMCPDoctorNetwork(mcpDoctorCmd); err != nil {
		t.Fatalf("runMCPDoctorNetwork() = %v", err)
	}
	want := []string{productionBaseURL, "https://eu.moose.armis.com/api/v1"}
	if strings.Join(checked, " ") != strings.Join(want, " ") {
		t.Errorf("checked %v, want %v", checked, want)
	}
}
