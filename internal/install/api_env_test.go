package install

import "testing"

func TestAPIRoot(t *testing.T) {
	for in, want := range map[string]string{
		"https://eu.moose.armis.com/api/v1":  "https://eu.moose.armis.com",
		"https://eu.moose.armis.com/api/v1/": "https://eu.moose.armis.com",
		"https://moose.armis.com/API/V2":     "https://moose.armis.com",
		" https://moose.armis.com/ ":         "https://moose.armis.com",
		"http://localhost:8001/api":          "http://localhost:8001/api",
	} {
		if got := APIRoot(in); got != want {
			t.Errorf("APIRoot(%q) = %q, want %q", in, got, want)
		}
	}
}
