package project

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

func ptr[T any](v T) *T { return &v }

// devScanFilters is a /scan-filters answer as Moose dev gives one, its
// threshold the tenant's.
const devScanFilters = `{
 "project_type": "ci_cd",
 "severity_threshold": {"value": "low", "source": "tenant"},
 "suppressions": {
  "severities": {"value": [], "source": "tenant"},
  "categories": {"value": ["license"], "source": "project"},
  "cwes": {"value": [89, 79, 79], "source": "project"}
 },
 "path_excludes": {"tenant": ["node_modules/"], "project": ["tests/"], "effective": ["node_modules/", "tests/"]},
 "override_count": 0,
 "fingerprint": "3e20e34625e822831be291a977168982ef3334aa3a75903483bc9b1b4742b4c3",
 "defaults_revision": 6,
 "armisignore": "severity:INFO\n"
}`

func decodeScanFilters(t *testing.T, body string) *model.ProjectScanFilters {
	t.Helper()
	var sf model.ProjectScanFilters
	if err := json.Unmarshal([]byte(body), &sf); err != nil {
		t.Fatal(err)
	}
	return &sf
}

func TestEffectiveView(t *testing.T) {
	v := EffectiveView(decodeScanFilters(t, devScanFilters))
	want := View{Hidden: []string{"INFO"}, Categories: []string{"license"}, CWEs: []int{79, 89},
		Paths: []string{"node_modules/", "tests/"}}
	if !equalViews(v, want) {
		t.Errorf("view = %+v, want %+v", v, want)
	}

	if v.Minimum != "LOW" || len(v.Suppressed) != 0 {
		t.Errorf("the project's settings: minimum %q, suppressed %v", v.Minimum, v.Suppressed)
	}

	for _, tt := range []struct {
		name           string
		threshold      *string
		severities     []string
		want           []string
		wantMinimum    string
		wantSuppressed []string
	}{
		{"no threshold", nil, nil, nil, "INFO", nil},
		{"info hides none", ptr("info"), nil, nil, "INFO", nil},
		{"medium", ptr("medium"), nil, []string{"LOW", "INFO"}, "MEDIUM", nil},
		{"medium and critical", ptr("medium"), []string{"critical"}, []string{"CRITICAL", "LOW", "INFO"},
			"MEDIUM", []string{"CRITICAL"}},
		{"suppressed only", nil, []string{"high", "info"}, []string{"HIGH", "INFO"}, "INFO", []string{"HIGH", "INFO"}},
		{"one suppressed below the minimum too", ptr("medium"), []string{"low"}, []string{"LOW", "INFO"},
			"MEDIUM", []string{"LOW"}},
		{"unknown threshold hides none", ptr("bogus"), nil, nil, "INFO", nil},
	} {
		sf := &model.ProjectScanFilters{
			SeverityThreshold: model.EffectiveThreshold{Value: tt.threshold},
			Suppressions:      model.EffectiveSuppressions{Severities: model.EffectiveStrings{Value: tt.severities}},
			PathExcludes:      &model.EffectivePathExcludes{},
		}
		got := EffectiveView(sf)
		if !slices.Equal(got.Hidden, tt.want) {
			t.Errorf("%s: hidden = %v, want %v", tt.name, got.Hidden, tt.want)
		}
		if got.Minimum != tt.wantMinimum || !slices.Equal(got.Suppressed, tt.wantSuppressed) {
			t.Errorf("%s: settings = %q %v, want %q %v", tt.name, got.Minimum, got.Suppressed,
				tt.wantMinimum, tt.wantSuppressed)
		}
	}

	sbom := EffectiveView(&model.ProjectScanFilters{})
	if !sbom.NoPaths {
		t.Error("a project without path excludes (sbom_upload) must not compare paths")
	}
	odd := EffectiveView(&model.ProjectScanFilters{Suppressions: model.EffectiveSuppressions{
		Categories: model.EffectiveStrings{Value: []string{"SAST", "container"}},
		CWEs:       model.EffectiveInts{Value: []int{0, 10000, 22}},
	}, PathExcludes: &model.EffectivePathExcludes{}})
	if !slices.Equal(odd.Categories, []string{"sast"}) || !slices.Equal(odd.CWEs, []int{22}) {
		t.Errorf("categories and CWEs a file can't state must be left out: %+v", odd)
	}
}

func TestFileView(t *testing.T) {
	f := Filters{MinSeverity: "MEDIUM", Severities: []string{"CRITICAL"}, Categories: []string{"sast"},
		CWEs: []int{79}, PathExcludes: []string{"a/", "b/", "a/"}}
	v := FileView(f)
	if !slices.Equal(v.Hidden, []string{"CRITICAL", "LOW", "INFO"}) || !slices.Equal(v.Paths, []string{"b/", "a/"}) {
		t.Errorf("view = %+v", v)
	}
	if empty := FileView(Filters{}); len(empty.Hidden)+len(empty.Categories)+len(empty.CWEs)+len(empty.Paths) != 0 {
		t.Errorf("no file hides none: %+v", empty)
	}
}

func TestCompare(t *testing.T) {
	base := View{Hidden: []string{"LOW", "INFO"}, Categories: []string{"sast"}, CWEs: []int{79},
		Paths: []string{"a/", "b/"}}
	for _, tt := range []struct {
		name string
		file View
		want []Kind
	}{
		{"equal", base, nil},
		{"severities", with(base, func(v *View) { v.Hidden = []string{"INFO"} }), []Kind{KindSeverities}},
		{"categories", with(base, func(v *View) { v.Categories = nil }), []Kind{KindCategories}},
		{"cwes", with(base, func(v *View) { v.CWEs = []int{79, 89} }), []Kind{KindCWEs}},
		{"paths as a set without !", with(base, func(v *View) { v.Paths = []string{"b/", "a/"} }), nil},
		{"a path more", with(base, func(v *View) { v.Paths = []string{"a/", "b/", "c/"} }), []Kind{KindPathExcludes}},
		{"every kind", View{}, []Kind{KindSeverities, KindCategories, KindCWEs, KindPathExcludes}},
	} {
		if got := Compare(tt.file, base); !slices.Equal(got, tt.want) {
			t.Errorf("%s: diffs = %v, want %v", tt.name, got, tt.want)
		}
	}

	// With a ! pattern the order decides what is excluded.
	project := View{Paths: []string{"docs/*", "!docs/keep.md"}}
	if diffs := Compare(View{Paths: []string{"!docs/keep.md", "docs/*"}}, project); !slices.Equal(diffs, []Kind{KindPathExcludes}) {
		t.Errorf("reordered with !: diffs = %v", diffs)
	}
	// A project without paths (sbom_upload) never differs on them.
	if diffs := Compare(View{Paths: []string{"x/"}}, View{NoPaths: true}); len(diffs) != 0 {
		t.Errorf("NoPaths: diffs = %v", diffs)
	}
	// The same severities hidden, however a minimum and suppressions split them.
	asMinimum := FileView(Filters{MinSeverity: "MEDIUM"})
	asSuppressed := FileView(Filters{MinSeverity: "INFO", Severities: []string{"LOW", "INFO"}})
	if diffs := Compare(asMinimum, asSuppressed); len(diffs) != 0 {
		t.Errorf("minimum Medium and suppressed Low, Info: diffs = %v", diffs)
	}
}

func TestTargets(t *testing.T) {
	file := View{Hidden: []string{"INFO"}, Categories: []string{"license"}, CWEs: []int{798},
		Paths: []string{"vendor/", "!vendor/keep/"}}
	project := View{Hidden: []string{"LOW", "INFO"}, Categories: []string{"sast"}, CWEs: []int{79},
		Paths: []string{"node_modules/", "vendor/"}}

	fileTarget, projectTarget, err := Targets(file, project, map[Kind]Choice{
		KindSeverities: KeepProject, KindCategories: KeepFile, KindCWEs: KeepBoth, KindPathExcludes: KeepBoth,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := View{Hidden: []string{"LOW", "INFO"}, Categories: []string{"license"}, CWEs: []int{79, 798},
		Paths: []string{"node_modules/", "vendor/", "!vendor/keep/"}}
	if !equalViews(fileTarget, want) || !equalViews(projectTarget, want) {
		t.Errorf("targets = %+v / %+v, want %+v", fileTarget, projectTarget, want)
	}

	// A kind not chosen keeps each side's own.
	fileTarget, projectTarget, err = Targets(file, project, map[Kind]Choice{KindCWEs: KeepFile})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fileTarget.Categories, file.Categories) || !slices.Equal(projectTarget.Categories, project.Categories) {
		t.Errorf("an unchosen kind changed: %+v / %+v", fileTarget, projectTarget)
	}
	if !slices.Equal(projectTarget.CWEs, []int{798}) {
		t.Errorf("CWEs = %v, want the file's", projectTarget.CWEs)
	}

	if _, _, err := Targets(file, project, map[Kind]Choice{KindSeverities: KeepBoth}); !errors.Is(err, ErrNoUnion) {
		t.Errorf("Both for severities: err = %v, want ErrNoUnion", err)
	}
	both, _ := Merged(KindCategories, View{Categories: []string{"license", "sast"}},
		View{Categories: []string{"iac", "sast"}}, KeepBoth)
	if !slices.Equal(both.Categories, []string{"sast", "iac", "license"}) {
		t.Errorf("the union keeps Categories' order: %v", both.Categories)
	}
}

func TestUpdateRequest(t *testing.T) {
	current := View{Hidden: []string{"MEDIUM", "LOW", "INFO"}, Categories: []string{"sast"}, CWEs: []int{79},
		Paths: []string{"node_modules/", "tests/"}}
	tenant := []string{"node_modules/"}

	req, kinds, err := UpdateRequest(current, current, tenant)
	if err != nil || len(kinds) != 0 || !EmptyUpdate(req) {
		t.Errorf("no difference: %+v %v %v", req, kinds, err)
	}

	target := View{Hidden: nil, Categories: nil, CWEs: []int{79}, Paths: []string{"node_modules/", "docs/"}}
	req, kinds, err = UpdateRequest(current, target, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kinds, []Kind{KindSeverities, KindCategories, KindPathExcludes}) {
		t.Errorf("kinds = %v", kinds)
	}
	body, _ := json.Marshal(req)
	// The minimum changes and nothing was suppressed before or after, so only
	// the minimum is sent.
	want := `{"severity_threshold":"info","suppressions":{"categories":[]},"path_excludes":["docs/"]}`
	if string(body) != want {
		t.Errorf("body = %s\nwant   %s", body, want)
	}

	// A minimum and suppressed severities, from what the target hides.
	req, _, _ = UpdateRequest(current, View{Hidden: []string{"CRITICAL", "LOW", "INFO"}, Categories: []string{"sast"},
		CWEs: []int{79}, Paths: current.Paths}, tenant)
	if body, _ = json.Marshal(req); string(body) != `{"severity_threshold":"medium","suppressions":{"severities":["critical"]}}` {
		t.Errorf("split: %s", body)
	}

	// Without the severities, the rest is kept.
	rest := WithoutSeverities(model.ProjectUpdateRequest{
		SeverityThreshold: ptr("info"),
		Suppressions:      &model.ProjectSuppressionsPatch{Severities: &[]string{}, CWEs: &[]int{798}},
	})
	if body, _ = json.Marshal(rest); string(body) != `{"suppressions":{"cwes":[798]}}` {
		t.Errorf("without severities: %s", body)
	}
	if !EmptyUpdate(WithoutSeverities(model.ProjectUpdateRequest{SeverityThreshold: ptr("info"),
		Suppressions: &model.ProjectSuppressionsPatch{Severities: &[]string{}}})) {
		t.Error("severities alone leave nothing to send")
	}

	// The tenant's paths apply first: a target without one can't be held.
	if _, _, err := UpdateRequest(current, with(current, func(v *View) { v.Paths = []string{"tests/"} }), tenant); !errors.Is(err, ErrPathsOutOfReach) {
		t.Errorf("dropping a tenant path: err = %v", err)
	}
	// Nor can one that puts a tenant pattern after a ! of the project's.
	if _, _, err := UpdateRequest(current, with(current, func(v *View) {
		v.Paths = []string{"!node_modules/keep/", "node_modules/"}
	}), tenant); !errors.Is(err, ErrPathsOutOfReach) {
		t.Errorf("reordering a tenant path after a !: err = %v", err)
	}
	// Values the API refuses are refused before anything is sent.
	if _, _, err := UpdateRequest(current, with(current, func(v *View) { v.Paths = []string{"node_modules/", "#x"} }), tenant); err == nil {
		t.Error("a path the API refuses must fail the request")
	}
	// armis:ignore cwe:770 reason:a fixed fixture of MaxSetupCWEs+1 (101) values, a constant, built to check the limit is enforced
	many := make([]int, MaxSetupCWEs+1)
	for i := range many {
		many[i] = i + 1
	}
	if _, _, err := UpdateRequest(current, with(current, func(v *View) { v.CWEs = many }), tenant); err == nil {
		t.Error("more CWEs than a project takes must fail the request")
	}
}

func TestKindNames(t *testing.T) {
	var names []string
	for _, k := range Kinds {
		names = append(names, k.String())
	}
	if !slices.Equal(names, []string{"severities", "categories", "cwes", "path_excludes"}) {
		t.Errorf("names = %v", names)
	}
	if KindSeverities.IsList() || !KindPathExcludes.IsList() {
		t.Error("only the severities have no union")
	}
}

func with(v View, change func(*View)) View {
	c := clone(v)
	change(&c)
	return c
}

func TestUpdateRequest_SendsEachSeveritySettingAlone(t *testing.T) {
	// The project's own settings: a minimum of Medium, nothing suppressed.
	current := View{Hidden: []string{"LOW", "INFO"}, Minimum: "MEDIUM"}
	for _, tt := range []struct {
		name   string
		target View
		want   string
	}{
		{"a severity suppressed besides keeps the minimum",
			View{Hidden: []string{"HIGH", "LOW", "INFO"}}, `{"suppressions":{"severities":["high"]}}`},
		{"a raised minimum keeps the suppressed severities",
			View{Hidden: []string{"MEDIUM", "LOW", "INFO"}}, `{"severity_threshold":"high"}`},
		{"a lowered minimum and a severity suppressed besides",
			View{Hidden: []string{"CRITICAL", "INFO"}}, `{"severity_threshold":"low","suppressions":{"severities":["critical"]}}`},
		{"answers that move the same severities to the other setting",
			View{Hidden: []string{"LOW", "INFO"}, Minimum: "INFO", Suppressed: []string{"LOW", "INFO"}},
			`{"severity_threshold":"info","suppressions":{"severities":["low","info"]}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, kinds, err := UpdateRequest(current, tt.target, nil)
			if err != nil || !slices.Equal(kinds, []Kind{KindSeverities}) {
				t.Fatalf("kinds = %v, err = %v", kinds, err)
			}
			if body, _ := json.Marshal(req); string(body) != tt.want {
				t.Errorf("body = %s\nwant   %s", body, tt.want)
			}
		})
	}

	// .armisignore hiding what the project hides changes nothing, whichever
	// settings the project states it with.
	held := View{Hidden: []string{"LOW", "INFO"}, Minimum: "INFO", Suppressed: []string{"LOW", "INFO"}}
	req, kinds, err := UpdateRequest(held, View{Hidden: []string{"LOW", "INFO"}}, nil)
	if err != nil || len(kinds) != 0 || !EmptyUpdate(req) {
		t.Errorf("the same severities hidden: %+v %v %v", req, kinds, err)
	}
	// Nor do answers that name the project's own settings.
	req, kinds, err = UpdateRequest(held, held, nil)
	if err != nil || len(kinds) != 0 || !EmptyUpdate(req) {
		t.Errorf("the same settings: %+v %v %v", req, kinds, err)
	}
}

func TestTargets_CarryTheProjectsSeveritySettings(t *testing.T) {
	file := View{Hidden: []string{"INFO"}}
	project := View{Hidden: []string{"LOW", "INFO"}, Minimum: "INFO", Suppressed: []string{"LOW", "INFO"}}

	// The file taking the project's severities states the project's own
	// settings, so its block names no minimum the project doesn't hold.
	fileTarget, projectTarget, err := Targets(file, project, map[Kind]Choice{KindSeverities: KeepProject})
	if err != nil {
		t.Fatal(err)
	}
	if f := fileTarget.Filters(); f.MinSeverity != "INFO" || !slices.Equal(f.Severities, []string{"LOW", "INFO"}) {
		t.Errorf("the file should state the project's settings: %+v", f)
	}
	if !sameSeveritySettings(projectTarget, project) {
		t.Errorf("the project keeps its settings: %+v", projectTarget)
	}

	// The project taking the file's reads them as a setup writes them.
	_, projectTarget, err = Targets(file, project, map[Kind]Choice{KindSeverities: KeepFile})
	if err != nil {
		t.Fatal(err)
	}
	if minimum, suppressed := projectTarget.SeveritySettings(); minimum != "LOW" || len(suppressed) != 0 {
		t.Errorf("the file's INFO is a minimum of Low: %s %v", minimum, suppressed)
	}
}

func equalViews(a, b View) bool {
	return slices.Equal(a.Hidden, b.Hidden) && slices.Equal(a.Categories, b.Categories) &&
		slices.Equal(a.CWEs, b.CWEs) && slices.Equal(a.Paths, b.Paths) && a.NoPaths == b.NoPaths
}
