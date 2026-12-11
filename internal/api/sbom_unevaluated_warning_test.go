package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSBOMUnevaluatedWarning(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		body     string
		wantOK   bool
		contains []string
		absent   []string
	}{
		{
			name:   "no SBOM scanning reports nothing",
			body:   `{"scan_status":"COMPLETED","results":{}}`,
			wantOK: false,
		},
		{
			name:   "every component checked reports nothing",
			body:   `{"scan_status":"COMPLETED","results":{},"sbom_scan_status":"COMPLETED","sbom_unevaluated_component_count":0}`,
			wantOK: false,
		},
		{
			name: "reasons are counted most common first and components are named",
			body: `{"scan_status":"COMPLETED","results":{},"sbom_scan_status":"COMPLETED",
				"sbom_unevaluated_component_count":3,
				"sbom_unevaluated_reasons":{"invalid_cpe":1,"no_identifier":2},
				"sbom_unevaluated_components":[
					{"path":"v1/bom.json","name":"Acme Tool","version":"1.0","reason":"no_identifier"},
					{"path":"v1/bom.json","name":"Agent","version":"","reason":"no_identifier"},
					{"path":"v2/bom.json","name":"DevExpress","version":"19.1.5","reason":"invalid_cpe"}]}`,
			wantOK: true,
			contains: []string{
				"3 SBOM component(s) could not be reliably checked for vulnerabilities, so their findings may be missing",
				"(2 no CPE or purl, 1 invalid CPE)",
				"For example: Acme Tool@1.0 (v1/bom.json), Agent (v1/bom.json), DevExpress@19.1.5 (v2/bom.json)",
			},
			absent: []string{"more"},
		},
		{
			name: "a capped component list is shortened with the full total",
			body: `{"scan_status":"COMPLETED","results":{},
				"sbom_unevaluated_component_count":972,
				"sbom_unevaluated_reasons":{"no_identifier":972},
				"sbom_unevaluated_components":[{"name":"a"},{"name":"b"},{"name":"c"},
				                               {"name":"d"},{"name":"e"},{"name":"f"}]}`,
			wantOK:   true,
			contains: []string{"972 SBOM component(s)", "For example: a, b, c, d, e and 967 more"},
			absent:   []string{"e, f"},
		},
		{
			name: "an unknown reason is still shown readably",
			body: `{"scan_status":"COMPLETED","results":{},
				"sbom_unevaluated_component_count":1,
				"sbom_unevaluated_reasons":{"new_backend_reason":1}}`,
			wantOK:   true,
			contains: []string{"(1 new backend reason)"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var resp ArtifactScanResultsResponse
			if err := json.Unmarshal([]byte(tt.body), &resp); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			msg, ok := resp.SBOMUnevaluatedWarning()

			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (msg %q)", ok, tt.wantOK, msg)
			}
			for _, want := range tt.contains {
				if !strings.Contains(msg, want) {
					t.Errorf("message %q does not contain %q", msg, want)
				}
			}
			for _, unwanted := range tt.absent {
				if strings.Contains(msg, unwanted) {
					t.Errorf("message %q should not contain %q", msg, unwanted)
				}
			}
		})
	}
}

func TestSBOMUnevaluatedWarningNilResponse(t *testing.T) {
	t.Parallel()
	var resp *ArtifactScanResultsResponse
	if msg, ok := resp.SBOMUnevaluatedWarning(); ok || msg != "" {
		t.Errorf("nil response: got (%q, %v), want (\"\", false)", msg, ok)
	}
}

func TestSBOMUnevaluatedWarningStripsControlCharactersFromSBOMText(t *testing.T) {
	t.Parallel()
	// Component names come from the scanned SBOM and can hold terminal escapes.
	r := &ArtifactScanResultsResponse{
		SBOMUnevaluatedComponentCount: 2,
		SBOMUnevaluatedReasons:        map[string]int{"odd\x1b[31m_reason": 2},
		SBOMUnevaluatedComponents: []UnevaluatedSBOMComponent{
			{Path: "bom.json\x1b[2K\x1b[1A", Name: "lib\x1b[2K", Version: "1.0\x07"},
			{Name: "\x1b\x07\x00"},
		},
	}

	msg, ok := r.SBOMUnevaluatedWarning()

	if !ok {
		t.Fatal("expected a warning")
	}
	if strings.ContainsAny(msg, "\x1b\x07\x00\r\n") {
		t.Fatalf("warning still holds control characters: %q", msg)
	}
	if !strings.Contains(msg, "lib") || !strings.Contains(msg, "odd") {
		t.Fatalf("expected the cleaned name and reason in the warning, got: %q", msg)
	}
	if !strings.Contains(msg, "and 1 more") {
		t.Fatalf("a name that is empty once cleaned is counted, not listed: %q", msg)
	}
}
