package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

const (
	linuxRule      = "title: L\nlogsource:\n  product: linux\n  category: process_creation\ndetection:\n  selection:\n    Image: /x\n  condition: selection\n"
	windowsRule    = "title: W\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  selection:\n    Image: x.exe\n  condition: selection\n"
	deprecatedRule = "title: D\nstatus: deprecated\nlogsource:\n  product: linux\ndetection:\n  selection:\n    Image: /x\n  condition: selection\n"
)

func TestIsLinuxRule(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		linuxRule:      true,
		windowsRule:    false,
		deprecatedRule: false,
		"status: unsupported\nlogsource:\n  product: linux\n": false,
		"title: no logsource\n":                               false,
		"not: [valid yaml":                                    false,
		"logsource:\n  product: Linux":                        true,
		"logsource:\n  category: dns\n":                       false,
	}
	for in, want := range cases {
		if got := isLinuxRule([]byte(in)); got != want {
			t.Errorf("isLinuxRule(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestDestPathForArchiveEntry(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"rules-emerging-threats/2025/a.yml":              "rules-emerging-threats/2025/a.yml",
		"sigma-abc123/rules-emerging-threats/2025/a.yml": "rules-emerging-threats/2025/a.yml",
		"sigma-abc123/rules-threat-hunting/linux/b.yml":  "rules-threat-hunting/linux/b.yml",
		"/rules/web/c.yml":                               "rules/web/c.yml",
	}
	for in, want := range cases {
		if got := destPathForArchiveEntry(in); got != want {
			t.Errorf("destPathForArchiveEntry(%q) = %q, want %q", in, got, want)
		}
	}
}

func listFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func makeZip(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rules.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func makeTarGz(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	_ = gz.Close()
	path := filepath.Join(t.TempDir(), "rules.tar.gz")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStageOtherLinuxRulesZip(t *testing.T) {
	t.Parallel()
	archive := makeZip(t, map[string]string{
		"rules/linux/a.yml":                          linuxRule, // source subdir: handled by the normal extraction
		"rules/linux/sub/b.yml":                      linuxRule,
		"rules-emerging-threats/2025/lnx.yml":        linuxRule,
		"rules-emerging-threats/2025/win.yml":        windowsRule,
		"rules-emerging-threats/2024/more/lnx2.yml":  linuxRule,
		"rules-threat-hunting/linux/hunt.yml":        linuxRule,
		"rules/web/odd_tagged_linux.yml":             linuxRule, // any folder counts
		"rules/windows/w.yml":                        windowsRule,
		"deprecated/old.yml":                         linuxRule, // retired folder
		"rules-emerging-threats/2025/deprecated.yml": deprecatedRule,
		"rules-emerging-threats/readme.md":           "x",
		"rules-emerging-threats/broken.yml":          "not: [valid yaml",
	})
	staged := t.TempDir()
	n, err := stageOtherLinuxRules(archive, "rules/linux", staged)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"linux-tagged/rules-emerging-threats/2024/more/lnx2.yml",
		"linux-tagged/rules-emerging-threats/2025/lnx.yml",
		"linux-tagged/rules-threat-hunting/linux/hunt.yml",
		"linux-tagged/rules/web/odd_tagged_linux.yml",
	}
	got := listFiles(t, staged)
	if n != len(want) || len(got) != len(want) {
		t.Fatalf("staged %d, files %v, want %v", n, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("files = %v, want %v", got, want)
		}
	}
}

func TestStageOtherLinuxRulesTarGz(t *testing.T) {
	t.Parallel()
	archive := makeTarGz(t, map[string]string{
		"sigma-abc123/rules/linux/a.yml":                   linuxRule,
		"sigma-abc123/rules-emerging-threats/2025/lnx.yml": linuxRule,
		"sigma-abc123/rules-emerging-threats/2025/win.yml": windowsRule,
	})
	staged := t.TempDir()
	n, err := stageOtherLinuxRules(archive, "rules/linux", staged)
	if err != nil {
		t.Fatal(err)
	}
	got := listFiles(t, staged)
	if n != 1 || len(got) != 1 || got[0] != "linux-tagged/rules-emerging-threats/2025/lnx.yml" {
		t.Fatalf("staged %d, files %v", n, got)
	}
}

func TestStageOtherLinuxRulesNoneIsNotAnError(t *testing.T) {
	t.Parallel()
	archive := makeZip(t, map[string]string{"rules/linux/a.yml": linuxRule})
	n, err := stageOtherLinuxRules(archive, "rules/linux", t.TempDir())
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v, want 0 and no error (core archive has no other Linux rules)", n, err)
	}
}

func TestPreferAllRulesAsset(t *testing.T) {
	t.Parallel()
	release := githubRelease{Assets: []githubReleaseAsset{
		{Name: "sigma_core.zip"},
		{Name: "sigma_all_rules.zip"},
		{Name: "sigma_emerging_threats_addon.zip"},
	}}
	if got := preferAllRulesAsset(release); got != "sigma_all_rules.zip" {
		t.Fatalf("got %q", got)
	}
	if got := preferAllRulesAsset(githubRelease{Assets: []githubReleaseAsset{{Name: "sigma_core.zip"}}}); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestIncludeOtherLinuxRulesDefaults(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		opts signaturesOptions
		want bool
	}{
		{"default", signaturesOptions{SourceSubdir: "rules/linux", IncludeOtherLinux: true}, true},
		{"default, slashes", signaturesOptions{SourceSubdir: "/rules/linux/", IncludeOtherLinux: true}, true},
		{"default, other subdir", signaturesOptions{SourceSubdir: "rules/windows", IncludeOtherLinux: true}, false},
		{"explicit off", signaturesOptions{SourceSubdir: "rules/linux", IncludeOtherLinuxSet: true}, false},
		{"explicit on, other subdir", signaturesOptions{SourceSubdir: "rules/windows", IncludeOtherLinux: true, IncludeOtherLinuxSet: true}, true},
	}
	for _, c := range cases {
		if got := c.opts.includeOtherLinuxRules(); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
