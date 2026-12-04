package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRepositoryManifestTracksReportedAssemblyFailures(t *testing.T) {
	manifest, err := loadManifest(filepath.Join("..", "..", "testdata", "corpus", "reported-libraries.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"coder-websocket":    "https://github.com/xgo-dev/llgo/issues/2464",
		"klauspost-compress": "https://github.com/xgo-dev/llgo/issues/2552",
		"go-hex":             "https://github.com/xgo-dev/llgo/issues/2576",
	}
	got := make(map[string]string, len(want))
	for _, library := range manifest.Libraries {
		if library.Origin == originLLGoIssue {
			got[library.ID] = strings.Join(library.Issues, ",")
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reported library issues = %#v, want %#v", got, want)
	}
	wantTargets := []string{
		"darwin/amd64",
		"darwin/arm64",
		"linux/386",
		"linux/amd64",
		"linux/arm",
		"linux/arm64",
		"windows/386",
		"windows/amd64",
		"windows/arm64",
		"js/wasm",
		"wasip1/wasm",
	}
	if !reflect.DeepEqual(manifest.Targets, wantTargets) {
		t.Fatalf("reported library targets = %#v, want %#v", manifest.Targets, wantTargets)
	}
}

func TestRepositoryManifestTracksEcosystemDiscoveries(t *testing.T) {
	manifest, err := loadManifest(filepath.Join("..", "..", "testdata", "corpus", "reported-libraries.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"anacrolix-mmsg":        true,
		"btcsuite-fastsha256":   true,
		"cespare-xxhash-v1":     true,
		"cespare-xxhash-v2":     true,
		"dchest-siphash":        true,
		"dgryski-go-bits":       true,
		"dgryski-go-marvin32":   true,
		"golang-snappy":         true,
		"klauspost-cpuid-v1":    true,
		"klauspost-cpuid-v2":    true,
		"klauspost-reedsolomon": true,
		"modern-go-gls":         true,
		"minio-highwayhash":     true,
		"pierrec-lz4-v4":        true,
		"roaring-bitmap":        true,
		"stevvooe-resumable":    true,
		"tmthrgd-go-bitwise":    true,
		"tmthrgd-go-popcount":   true,
		"x-net":                 true,
		"x-sys":                 true,
		"zeebo-this":            true,
	}
	got := make(map[string]bool, len(want))
	for _, library := range manifest.Libraries {
		if library.Origin == originEcosystemScan {
			got[library.ID] = true
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ecosystem-discovered libraries = %#v, want %#v", got, want)
	}
}

func TestCheckLatestReleaseOnlyAllowsExactBlockedVersion(t *testing.T) {
	library := libraryManifest{
		ID:            "example",
		Module:        "example.com/lib",
		Version:       "v1.1.1",
		BlockedLatest: &blockedRelease{Version: "v1.2.0", Reason: "fails to build for wasm"},
	}
	for _, tc := range []struct {
		path, version, want string
	}{
		{library.Module, "v1.1.1", "latest version confirmed"},
		{library.Module, "v1.2.0", "fails to build for wasm"},
		{library.Module, "v1.2.1", ""},
		{"example.com/other", "v1.2.0", ""},
	} {
		got, err := checkLatestRelease(library, moduleInfo{Path: tc.path, Version: tc.version})
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), "update the pinned corpus") {
				t.Errorf("%s@%s: expected a pin update, got %q, %v", tc.path, tc.version, got, err)
			}
		} else if err != nil || !strings.Contains(got, tc.want) {
			t.Errorf("%s@%s: got %q, %v, want %q", tc.path, tc.version, got, err, tc.want)
		}
	}
}

func TestTranslatorInvocationFiltersExactModule(t *testing.T) {
	invocation := makeTranslatorInvocation("/corpus", "example.com/root", "/tmp/out", "/repo", "/bin/llc-22", "/tmp/report.json")
	if invocation.Dir != "/corpus" {
		t.Fatalf("translator directory = %q, want corpus module", invocation.Dir)
	}
	if !containsString(invocation.Args, "-patterns=example.com/root/...") {
		t.Fatalf("translator args = %#v, want module package pattern", invocation.Args)
	}
	if !containsString(invocation.Args, "-module-path=example.com/root") {
		t.Fatalf("translator args = %#v, want exact module ownership filter", invocation.Args)
	}
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestValidateReportRejectsSilentlySkippedTarget(t *testing.T) {
	library := libraryManifest{
		ID: "example",
		Inventory: map[string]expectedInventory{
			"linux/amd64": {AsmFiles: 1, Packages: []string{"example.com/lib"}},
		},
	}
	report := matrixReport{
		Targets:      []targetReport{{Goos: "linux", Goarch: "amd64", TotalPkgs: 1, AsmPackages: []string{"example.com/lib"}, TotalAsm: 1, Success: 1}},
		TotalTargets: 1,
		TotalAsm:     1,
		Success:      1,
	}
	err := validateReport([]string{"linux/amd64", "linux/arm64"}, library, report)
	if err == nil || !strings.Contains(err.Error(), "target coverage changed") {
		t.Fatalf("validateReport() error = %v, want target coverage failure", err)
	}
}

func TestValidateReportRejectsInventoryDrift(t *testing.T) {
	library := libraryManifest{
		ID: "example",
		Inventory: map[string]expectedInventory{
			"linux/amd64": {AsmFiles: 1, Packages: []string{"example.com/lib"}},
		},
	}
	report := matrixReport{
		Targets:      []targetReport{{Goos: "linux", Goarch: "amd64", TotalPkgs: 1, AsmPackages: []string{"example.com/lib/newasm"}, TotalAsm: 1, Success: 1}},
		TotalTargets: 1,
		TotalAsm:     1,
		Success:      1,
	}
	err := validateReport([]string{"linux/amd64"}, library, report)
	if err == nil || !strings.Contains(err.Error(), "assembly inventory changed") {
		t.Fatalf("validateReport() error = %v, want inventory failure", err)
	}
}

func TestCorpusRequiresOneObjectPerAssemblyIR(t *testing.T) {
	out := t.TempDir()
	target := targetReport{Goos: "linux", Goarch: "amd64", TotalAsm: 1, Success: 1}
	dir := filepath.Join(out, "linux-amd64", "example")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "test.s")
	if err := os.WriteFile(base+".ll", []byte("target triple = \"x86_64-unknown-linux-gnu\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		content []byte
	}{{"missing", nil}, {"empty", []byte{}}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.content != nil {
				if err := os.WriteFile(base+".o", tc.content, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkObjectArtifacts(out, []targetReport{target}); err == nil {
				t.Fatal("accepted report without object")
			}
		})
	}
}
