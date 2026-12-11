package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSBOMIdentifierWarning(t *testing.T) {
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
			name:   "no ambiguous CPE reports nothing",
			body:   `{"scan_status":"COMPLETED","results":{},"sbom_scan_status":"COMPLETED","sbom_identifier_warning_count":0}`,
			wantOK: false,
		},
		{
			name: "warnings are counted most common first and components show their CPEs",
			body: `{"scan_status":"COMPLETED","results":{},"sbom_scan_status":"COMPLETED",
				"sbom_identifier_warning_count":3,
				"sbom_identifier_warnings":{"several_products_in_cpe":1,"conflicting_cpe_versions":2},
				"sbom_identifier_warning_components":[
					{"path":"v1/bom.json","name":"Acrobat Reader","version":"20.006","warning":"several_products_in_cpe",
					 "cpes":["cpe:/a:adobe:acrobat:20.006","cpe:/a:adobe:acrobat_reader:20.006"]},
					{"path":"v2/bom.json","name":"curl","version":"7.65.2","warning":"conflicting_cpe_versions",
					 "cpes":["cpe:2.3:a:haxx:curl:7.65:*:*:*:*:*:*:*","cpe:2.3:a:haxx:curl:7.78:*:*:*:*:*:*:*"]},
					{"path":"","name":"zlib","version":"","warning":"conflicting_cpe_versions","cpes":[]}]}`,
			wantOK: true,
			contains: []string{
				"3 SBOM component(s) declare CPEs that may not describe them",
				"(2 listing conflicting versions, 1 listing several products).",
				"For example: Acrobat Reader@20.006 (v1/bom.json: adobe:acrobat, adobe:acrobat_reader), " +
					"curl@7.65.2 (v2/bom.json: haxx:curl:7.65, haxx:curl:7.78), zlib",
			},
			absent: []string{"more", "skipped", "not checked", "could not"},
		},
		{
			name: "unrelated and realigned CPEs are worded",
			body: `{"scan_status":"COMPLETED","results":{},
				"sbom_identifier_warning_count":2,
				"sbom_identifier_warnings":{"cpe_unverified":1,"cpe_version_aligned":1},
				"sbom_identifier_warning_components":[
					{"path":"bom.json","name":"matrix","version":"0.4.2","warning":"cpe_unverified",
					 "cpes":["cpe:2.3:a:matrix:matrix:0.4.2:*:*:*:*:*:*:*"]},
					{"path":"bom.json","name":"numpy","version":"1.24.0","warning":"cpe_version_aligned",
					 "cpes":["cpe:2.3:a:numpy:numpy:1.24.0:*:*:*:*:*:*:*"]}]}`,
			wantOK: true,
			contains: []string{
				"2 SBOM component(s) declare CPEs that may not describe them " +
					"(1 naming an unrelated product that was not checked, " +
					"1 listing another version that was replaced by the component's).",
				"For example: matrix@0.4.2 (bom.json: matrix:matrix:0.4.2), " +
					"numpy@1.24.0 (bom.json: numpy:numpy:1.24.0)",
			},
			absent: []string{"cpe unverified", "cpe version aligned"},
		},
		{
			name: "a CPE that does not parse is shown whole",
			body: `{"scan_status":"COMPLETED","results":{},
				"sbom_identifier_warning_count":1,
				"sbom_identifier_warnings":{"several_products_in_cpe":1},
				"sbom_identifier_warning_components":[
					{"name":"tool","cpes":["cpe:2.3:a:acme","not-a-cpe","cpe:/a:acme:tool:1.0"]}]}`,
			wantOK:   true,
			contains: []string{"For example: tool (cpe:2.3:a:acme, not-a-cpe, acme:tool:1.0)"},
		},
		{
			name: "a capped component list is shortened with the full total",
			body: `{"scan_status":"COMPLETED","results":{},
				"sbom_identifier_warning_count":40,
				"sbom_identifier_warnings":{"conflicting_cpe_versions":40},
				"sbom_identifier_warning_components":[{"name":"a"},{"name":"b"},{"name":"c"},
				                                      {"name":"d"},{"name":"e"},{"name":"f"}]}`,
			wantOK:   true,
			contains: []string{"40 SBOM component(s)", "For example: a, b, c, d, e and 35 more"},
			absent:   []string{"e, f"},
		},
		{
			name: "an unknown warning is still shown readably",
			body: `{"scan_status":"COMPLETED","results":{},
				"sbom_identifier_warning_count":1,
				"sbom_identifier_warnings":{"new_backend_warning":1}}`,
			wantOK:   true,
			contains: []string{"(1 new backend warning)"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var resp ArtifactScanResultsResponse
			if err := json.Unmarshal([]byte(tt.body), &resp); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}

			msg, ok := resp.SBOMIdentifierWarning()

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

func TestSBOMIdentifierWarningNilResponse(t *testing.T) {
	t.Parallel()
	var resp *ArtifactScanResultsResponse
	if msg, ok := resp.SBOMIdentifierWarning(); ok || msg != "" {
		t.Errorf("nil response: got (%q, %v), want (\"\", false)", msg, ok)
	}
}

func TestSBOMIdentifierWarningStripsControlCharactersFromSBOMText(t *testing.T) {
	t.Parallel()
	// Component names and CPEs come from the scanned SBOM and can hold terminal escapes.
	r := &ArtifactScanResultsResponse{
		SBOMIdentifierWarningCount: 2,
		SBOMIdentifierWarnings:     map[string]int{"odd\x1b[31m_warning": 2},
		SBOMIdentifierWarningComponents: []IdentifierWarningSBOMComponent{
			{
				Path: "bom.json\x1b[2K\x1b[1A", Name: "lib\x1b[2K", Version: "1.0\x07",
				CPEs: []string{"cpe:/a:acme:lib\x1b[2K:1.0", "junk\x1b]0;title\x07"},
			},
			{Name: "\x1b\x07\x00"},
		},
	}

	msg, ok := r.SBOMIdentifierWarning()

	if !ok {
		t.Fatal("expected a warning")
	}
	if strings.ContainsAny(msg, "\x1b\x07\x00\r\n") {
		t.Fatalf("warning still holds control characters: %q", msg)
	}
	if !strings.Contains(msg, "lib") || !strings.Contains(msg, "odd") || !strings.Contains(msg, "acme:lib") {
		t.Fatalf("expected the cleaned name, CPE and warning in the message, got: %q", msg)
	}
	if !strings.Contains(msg, "and 1 more") {
		t.Fatalf("a name that is empty once cleaned is counted, not listed: %q", msg)
	}
}

func TestSBOMCPEsText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cpes []string
		want string
	}{
		{
			name: "several products drop the version",
			cpes: []string{"cpe:/a:adobe:acrobat:20.006", "cpe:/a:adobe:acrobat_reader:20.006"},
			want: "adobe:acrobat, adobe:acrobat_reader",
		},
		{
			name: "one product keeps the versions",
			cpes: []string{"cpe:2.3:a:haxx:curl:7.65:*:*:*:*:*:*:*", "cpe:2.3:a:haxx:curl:7.78:*:*:*:*:*:*:*"},
			want: "haxx:curl:7.65, haxx:curl:7.78",
		},
		{
			name: "a product named twice among several is shown once",
			cpes: []string{"cpe:/a:adobe:acrobat:1", "cpe:/a:adobe:acrobat:2", "cpe:/a:adobe:reader:1"},
			want: "adobe:acrobat, adobe:reader",
		},
		{
			name: "an escaped colon in a CPE 2.3 field does not split it",
			cpes: []string{`cpe:2.3:a:acme:tool\:pro:1.0:*:*:*:*:*:*:*`, `cpe:2.3:a:acme:tool\:pro:2.0:*:*:*:*:*:*:*`},
			want: "acme:tool:pro:1.0, acme:tool:pro:2.0",
		},
		{
			name: "case and percent-encoding do not split one product",
			cpes: []string{"cpe:/a:Adobe:Acrobat%5fDC:20.006", "cpe:2.3:a:adobe:acrobat_dc:21.001:*:*:*:*:*:*:*"},
			want: "adobe:acrobat_dc:20.006, adobe:acrobat_dc:21.001",
		},
		{
			name: "the part tells products apart when nothing else does",
			cpes: []string{"cpe:2.3:a:gnu:gnupg:2.2:*:*:*:*:*:*:*", "cpe:2.3:o:gnu:gnupg:2.2:*:*:*:*:*:*:*"},
			want: "a:gnu:gnupg, o:gnu:gnupg",
		},
		{
			name: "a different update is shown with the version",
			cpes: []string{"cpe:2.3:a:flexera:installshield:2016:sp2:*:*:*:*:*:*", "cpe:/a:flexera:installshield:2016"},
			want: "flexera:installshield:2016:sp2, flexera:installshield:2016",
		},
		{
			name: "CPEs that shorten to one entry are shown whole",
			cpes: []string{"cpe:/a:acme:tool:1.0::~~~windows~~", "cpe:/a:acme:tool:1.0::~~~linux~~"},
			want: "cpe:/a:acme:tool:1.0::~~~windows~~, cpe:/a:acme:tool:1.0::~~~linux~~",
		},
		{
			name: "a URI without a version shows the product",
			cpes: []string{"cpe:/a:acme:tool", "cpe:/a:other:tool"},
			want: "acme:tool, other:tool",
		},
		{
			name: "a CPE missing its product is shown whole",
			cpes: []string{"cpe:2.3:a:acme", "cpe:/a:*:tool:1.0"},
			want: "cpe:2.3:a:acme, cpe:/a:*:tool:1.0",
		},
		{
			name: "no CPEs show nothing",
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := sbomCPEsText(tt.cpes); got != tt.want {
				t.Errorf("sbomCPEsText(%q) = %q, want %q", tt.cpes, got, tt.want)
			}
		})
	}
}
