package auth

import (
	"strings"
	"testing"
)

func TestNormalizeRegion(t *testing.T) {
	for _, tt := range []struct {
		raw, want string
		wantErr   bool
	}{
		{"", "", false},
		{"   ", "", false},
		{"eu1", "eu1", false},
		{" EU1 ", "eu1", false},
		{"Us1", "us1", false},
		{"au1", "au1", false},
		{"eu", "", true},
		{"eu1.evil.com", "", true},
		{"mars1", "", true},
	} {
		got, err := NormalizeRegion(tt.raw)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("NormalizeRegion(%q) = %q, %v; want %q, error %v", tt.raw, got, err, tt.want, tt.wantErr)
		}
		if err != nil && !strings.Contains(err.Error(), "us1, eu1, au1") {
			t.Errorf("NormalizeRegion(%q) error %q does not list the valid regions", tt.raw, err)
		}
	}
}

func TestRegionForBaseURL(t *testing.T) {
	for url, want := range map[string]string{
		"https://eu.moose.armis.com":  "eu1",
		"https://eu.moose.armis.com/": "eu1",
		"https://moose.armis.com":     "", // shared by us1 and au1
		"https://moose-dev.armis.com": "",
		"http://localhost:8001":       "",
	} {
		if got := RegionForBaseURL(url); got != want {
			t.Errorf("RegionForBaseURL(%q) = %q, want %q", url, got, want)
		}
	}
}
