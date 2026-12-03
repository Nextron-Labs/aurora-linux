package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sigmaRule returns a Sigma rule that Aurora's loader accepts.
func sigmaRule(id string) string {
	return "title: Test " + id + "\nid: " + id + "\nlevel: high\nlogsource:\n  product: linux\n  category: process_creation\n" +
		"detection:\n  selection:\n    Image: /usr/bin/" + id + "\n  condition: selection\n"
}

// brokenRule is a rule file the Sigma loader cannot read.
const brokenRule = "title: broken\ndetection: [unclosed\n"

// fakeReleases serves the GitHub API and downloads for one SigmaHQ release
// and one Aurora release, which tests can change between runs.
type fakeReleases struct {
	mu           sync.Mutex
	sigmaTag     string
	sigmaFiles   map[string]string
	auroraTag    string
	auroraBinary string

	sigmaDownloads  atomic.Int32
	auroraDownloads atomic.Int32
}

func newFakeReleases(t *testing.T) (*fakeReleases, *httptest.Server) {
	t.Helper()
	f := &fakeReleases{}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/repos/SigmaHQ/sigma/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName:    f.sigmaTag,
				TarballURL: srv.URL + "/sigma/" + f.sigmaTag + ".tar.gz",
			})
		case "/sigma/" + f.sigmaTag + ".tar.gz":
			f.sigmaDownloads.Add(1)
			files := map[string]string{}
			for name, content := range f.sigmaFiles {
				files["SigmaHQ-sigma-abc123/"+name] = content
			}
			_, _ = w.Write(tarGzBytes(t, files))
		case "/repos/Nextron-Labs/aurora-linux/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: f.auroraTag,
				Assets: []githubReleaseAsset{{
					Name:               fmt.Sprintf("aurora-linux-%s-%s-%s.tar.gz", f.auroraTag, runtime.GOOS, runtime.GOARCH),
					BrowserDownloadURL: srv.URL + "/aurora/" + f.auroraTag,
				}},
			})
		case "/aurora/" + f.auroraTag:
			f.auroraDownloads.Add(1)
			_, _ = w.Write(tarGzBytes(t, map[string]string{"aurora-linux/aurora": f.auroraBinary}))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeReleases) setSigma(tag string, files map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sigmaTag, f.sigmaFiles = tag, files
}

func (f *fakeReleases) setAurora(tag, binary string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auroraTag, f.auroraBinary = tag, binary
}

func tarGzBytes(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Error(err)
		}
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// sigmaLayout returns the default install layout below a temp dir: the rules
// directory and the backup directory update-signatures uses by default.
func sigmaLayout(t *testing.T) (rulesDir, backupDir string) {
	root := t.TempDir()
	rulesDir = filepath.Join(root, "sigma-rules", "rules", "linux")
	return rulesDir, filepath.Join(root, "backup")
}

func sigOpts(srv *httptest.Server, rulesDir string) signaturesOptions {
	return signaturesOptions{
		Repo:                   "SigmaHQ/sigma",
		Version:                "latest",
		RulesDir:               rulesDir,
		SourceSubdir:           defaultSourceSubdir,
		GitHubToken:            "test-token",
		IncludeEmergingThreats: true,
		maintenanceOptions:     maintenanceOptions{KeepBackups: defaultKeepBackups, apiBase: srv.URL},
	}
}

func mustUpdateSignatures(t *testing.T, opts signaturesOptions, want updateOutcome) {
	t.Helper()
	got, err := runUpdateSignatures(context.Background(), opts)
	if err != nil {
		t.Fatalf("runUpdateSignatures() error = %v", err)
	}
	if got != want {
		t.Fatalf("runUpdateSignatures() outcome = %d, want %d", got, want)
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s) error = %v", path, err)
	}
	return string(data)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s) error = %v", dir, err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func TestUpdateSignaturesNothingToDoWhenCurrent(t *testing.T) {
	t.Parallel()
	f, srv := newFakeReleases(t)
	f.setSigma("r1", map[string]string{"rules/linux/a.yml": sigmaRule("a")})
	rulesDir, _ := sigmaLayout(t)
	opts := sigOpts(srv, rulesDir)

	mustUpdateSignatures(t, opts, outcomeInstalled)
	source := readFileString(t, filepath.Join(filepath.Dir(filepath.Dir(rulesDir)), "SOURCE.txt"))
	if !strings.Contains(source, "release=r1\n") || !strings.Contains(source, "rules_sha256=") {
		t.Fatalf("SOURCE.txt = %q", source)
	}

	// Same release: nothing is downloaded or replaced.
	mustUpdateSignatures(t, opts, outcomeUnchanged)
	if n := f.sigmaDownloads.Load(); n != 1 {
		t.Fatalf("archive downloaded %d times, want 1", n)
	}
	if got := opts.exitStatus(outcomeUnchanged); got != 0 {
		t.Fatalf("exit status without --detailed-exit-code = %d, want 0", got)
	}
	opts.DetailedExitCode = true
	if got := opts.exitStatus(outcomeUnchanged); got != exitUnchanged {
		t.Fatalf("exit status with --detailed-exit-code = %d, want %d", got, exitUnchanged)
	}
	if got := opts.exitStatus(outcomeInstalled); got != 0 {
		t.Fatalf("exit status of an install with --detailed-exit-code = %d, want 0", got)
	}

	// --force installs it again.
	opts.Force = true
	mustUpdateSignatures(t, opts, outcomeInstalled)

	// A new release is installed.
	opts.Force = false
	f.setSigma("r2", map[string]string{"rules/linux/b.yml": sigmaRule("b")})
	mustUpdateSignatures(t, opts, outcomeInstalled)
	if _, err := os.Stat(filepath.Join(rulesDir, "b.yml")); err != nil {
		t.Fatalf("rule of r2 not installed: %v", err)
	}
}

func TestUpdateSignaturesReinstallsChangedRules(t *testing.T) {
	t.Parallel()
	f, srv := newFakeReleases(t)
	f.setSigma("r1", map[string]string{"rules/linux/a.yml": sigmaRule("a")})
	rulesDir, _ := sigmaLayout(t)
	opts := sigOpts(srv, rulesDir)
	mustUpdateSignatures(t, opts, outcomeInstalled)

	// SOURCE.txt still names r1, but the rules are not r1's any more (edited,
	// or replaced by install-service.sh --rules-source).
	if err := os.WriteFile(filepath.Join(rulesDir, "a.yml"), []byte(sigmaRule("edited")), 0o644); err != nil {
		t.Fatal(err)
	}
	mustUpdateSignatures(t, opts, outcomeInstalled)
	if got := readFileString(t, filepath.Join(rulesDir, "a.yml")); got != sigmaRule("a") {
		t.Fatalf("a.yml = %q, want the release's rule", got)
	}
}

func TestUpdateSignaturesRefusesRulesThatDoNotLoad(t *testing.T) {
	t.Parallel()
	f, srv := newFakeReleases(t)
	f.setSigma("r1", map[string]string{"rules/linux/a.yml": sigmaRule("a")})
	rulesDir, backupDir := sigmaLayout(t)
	opts := sigOpts(srv, rulesDir)
	mustUpdateSignatures(t, opts, outcomeInstalled)
	sourcePath := signatureSourcePath(rulesDir)
	sourceBefore := readFileString(t, sourcePath)

	f.setSigma("r2", map[string]string{"rules/linux/broken.yml": brokenRule})
	_, err := runUpdateSignatures(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "refusing the rules of release r2") {
		t.Fatalf("runUpdateSignatures() error = %v, want a refusal", err)
	}
	if got := dirNames(t, rulesDir); len(got) != 1 || got[0] != "a.yml" {
		t.Fatalf("rules dir = %v, want the old rules", got)
	}
	if got := readFileString(t, sourcePath); got != sourceBefore {
		t.Fatalf("SOURCE.txt changed:\n%s", got)
	}
	if backups, _ := listBackups(backupDir, rulesBackupPrefix(rulesDir)); len(backups) != 0 {
		t.Fatalf("backups = %v, want none", backups)
	}
}

func TestUpdateSignaturesBackupsOutsideRulesTreeAndPruned(t *testing.T) {
	t.Parallel()
	f, srv := newFakeReleases(t)
	rulesDir, backupDir := sigmaLayout(t)
	opts := sigOpts(srv, rulesDir)
	opts.KeepBackups = 2

	for i := 1; i <= 5; i++ {
		f.setSigma(fmt.Sprintf("r%d", i), map[string]string{
			fmt.Sprintf("rules/linux/r%d.yml", i): sigmaRule(fmt.Sprintf("r%d", i)),
		})
		mustUpdateSignatures(t, opts, outcomeInstalled)
	}

	// Nothing but the rules next to the rules: aurora --rules on a parent
	// directory must not load backups.
	if got := dirNames(t, filepath.Dir(rulesDir)); len(got) != 1 || got[0] != "linux" {
		t.Fatalf("rules parent holds %v, want only linux", got)
	}
	backups, err := listBackups(backupDir, rulesBackupPrefix(rulesDir))
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 2 {
		t.Fatalf("backups = %v, want 2", backups)
	}
	// The newest backup holds the rules of r4 and the SOURCE.txt naming r4.
	newest := backups[len(backups)-1]
	if _, err := os.Stat(filepath.Join(newest, "linux", "r4.yml")); err != nil {
		t.Fatalf("newest backup does not hold r4: %v", err)
	}
	if src := readFileString(t, filepath.Join(newest, sourceFileName)); !strings.Contains(src, "release=r4\n") {
		t.Fatalf("newest backup SOURCE.txt = %q", src)
	}
}

func TestUpdateSignaturesRollback(t *testing.T) {
	t.Parallel()
	f, srv := newFakeReleases(t)
	rulesDir, backupDir := sigmaLayout(t)
	opts := sigOpts(srv, rulesDir)
	sourcePath := signatureSourcePath(rulesDir)

	f.setSigma("r1", map[string]string{"rules/linux/a.yml": sigmaRule("a")})
	mustUpdateSignatures(t, opts, outcomeInstalled)
	f.setSigma("r2", map[string]string{"rules/linux/b.yml": sigmaRule("b")})
	mustUpdateSignatures(t, opts, outcomeInstalled)

	rollback := opts
	rollback.Rollback = true
	mustUpdateSignatures(t, rollback, outcomeRolledBack)
	if got := dirNames(t, rulesDir); len(got) != 1 || got[0] != "a.yml" {
		t.Fatalf("rules dir after rollback = %v, want r1's rules", got)
	}
	if src := readFileString(t, sourcePath); !strings.Contains(src, "release=r1\n") {
		t.Fatalf("SOURCE.txt after rollback = %q, want r1", src)
	}

	// r2 was rolled back: it is not installed again, and not downloaded.
	downloads := f.sigmaDownloads.Load()
	mustUpdateSignatures(t, opts, outcomeUnchanged)
	if f.sigmaDownloads.Load() != downloads {
		t.Fatal("rolled-back release was downloaded again")
	}
	if got := dirNames(t, rulesDir); got[0] != "a.yml" {
		t.Fatalf("rules dir = %v, want r1's rules", got)
	}

	// A newer release is installed.
	f.setSigma("r3", map[string]string{"rules/linux/c.yml": sigmaRule("c")})
	mustUpdateSignatures(t, opts, outcomeInstalled)

	// --force installs a rolled-back release.
	f.setSigma("r2", map[string]string{"rules/linux/b.yml": sigmaRule("b")})
	mustUpdateSignatures(t, opts, outcomeUnchanged)
	opts.Force = true
	mustUpdateSignatures(t, opts, outcomeInstalled)
	if got := dirNames(t, rulesDir); got[0] != "b.yml" {
		t.Fatalf("rules dir = %v, want r2's rules", got)
	}

	// The rollback consumed the backup it restored: left are r1 (replaced by
	// r3) and r3 (replaced by r2).
	if backups, _ := listBackups(backupDir, rulesBackupPrefix(rulesDir)); len(backups) != 2 {
		t.Fatalf("backups = %v, want 2", backups)
	}

	// Without a backup, a rollback fails and changes nothing.
	noBackups := rollback
	noBackups.BackupDir = filepath.Join(t.TempDir(), "none")
	if _, err := runUpdateSignatures(context.Background(), noBackups); err == nil || !strings.Contains(err.Error(), "no backup") {
		t.Fatalf("rollback without backups: error = %v", err)
	}
	if got := dirNames(t, rulesDir); got[0] != "b.yml" {
		t.Fatalf("rules dir = %v, want r2's rules", got)
	}
}

const (
	goodBinary = "#!/bin/sh\necho 'aurora version v1'\n"
	newBinary  = "#!/bin/sh\necho 'aurora version v2'\n"
)

func upOpts(srv *httptest.Server, installPath string) upgradeOptions {
	return upgradeOptions{
		Repo:               "Nextron-Labs/aurora-linux",
		Version:            "latest",
		InstallPath:        installPath,
		TargetOS:           runtime.GOOS,
		TargetArch:         runtime.GOARCH,
		GitHubToken:        "test-token",
		maintenanceOptions: maintenanceOptions{KeepBackups: defaultKeepBackups, apiBase: srv.URL},
	}
}

func mustUpgradeAurora(t *testing.T, opts upgradeOptions, want updateOutcome) {
	t.Helper()
	got, err := runUpgradeAurora(context.Background(), opts)
	if err != nil {
		t.Fatalf("runUpgradeAurora() error = %v", err)
	}
	if got != want {
		t.Fatalf("runUpgradeAurora() outcome = %d, want %d", got, want)
	}
}

// The upgrade tests run the new binary. They are not parallel: a binary
// written while another test forks can fail to start with ETXTBSY.

func TestUpgradeAuroraNothingToDoWhenIdentical(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script binary")
	}
	f, srv := newFakeReleases(t)
	f.setAurora("v1", goodBinary)
	root := t.TempDir()
	installPath := filepath.Join(root, "aurora")
	if err := os.WriteFile(installPath, []byte(goodBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := upOpts(srv, installPath)
	mustUpgradeAurora(t, opts, outcomeUnchanged)
	if _, err := os.Stat(filepath.Join(root, "backup")); !os.IsNotExist(err) {
		t.Fatalf("backup directory created for a no-op: %v", err)
	}
	opts.Force = true
	mustUpgradeAurora(t, opts, outcomeInstalled)
}

func TestUpgradeAuroraInstallsAndRollsBack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script binary")
	}
	f, srv := newFakeReleases(t)
	root := t.TempDir()
	installPath := filepath.Join(root, "aurora")
	backupDir := filepath.Join(root, "backup")
	if err := os.WriteFile(installPath, []byte(goodBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := upOpts(srv, installPath)

	f.setAurora("v2", newBinary)
	mustUpgradeAurora(t, opts, outcomeInstalled)
	if got := readFileString(t, installPath); got != newBinary {
		t.Fatalf("installed binary = %q", got)
	}
	if _, err := os.Stat(installPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staged binary left behind: %v", err)
	}
	if backups, _ := listBackups(backupDir, "aurora"); len(backups) != 1 {
		t.Fatalf("backups = %v, want 1", backups)
	}

	rollback := opts
	rollback.Rollback = true
	mustUpgradeAurora(t, rollback, outcomeRolledBack)
	if got := readFileString(t, installPath); got != goodBinary {
		t.Fatalf("binary after rollback = %q, want the old one", got)
	}
	if backups, _ := listBackups(backupDir, "aurora"); len(backups) != 0 {
		t.Fatalf("backups after rollback = %v, want none", backups)
	}

	// v2 was rolled back: not installed again without --force.
	mustUpgradeAurora(t, opts, outcomeUnchanged)
	if got := readFileString(t, installPath); got != goodBinary {
		t.Fatalf("binary = %q, want the old one", got)
	}
	opts.Force = true
	mustUpgradeAurora(t, opts, outcomeInstalled)
	if got := readFileString(t, installPath); got != newBinary {
		t.Fatalf("binary after --force = %q", got)
	}
}

func TestUpgradeAuroraRefusesBinaryThatDoesNotRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script binary")
	}
	f, srv := newFakeReleases(t)
	f.setAurora("v2", "\x7fELF truncated download")
	root := t.TempDir()
	installPath := filepath.Join(root, "aurora")
	if err := os.WriteFile(installPath, []byte(goodBinary), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := runUpgradeAurora(context.Background(), upOpts(srv, installPath))
	if err == nil || !strings.Contains(err.Error(), "does not run") {
		t.Fatalf("runUpgradeAurora() error = %v, want a refusal", err)
	}
	if got := readFileString(t, installPath); got != goodBinary {
		t.Fatalf("installed binary = %q, want the old one", got)
	}
	if got := dirNames(t, root); len(got) != 1 || got[0] != "aurora" {
		t.Fatalf("install dir = %v, want only the old binary", got)
	}
}

func TestPruneBackupsKeepsNewest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{
		"rules-linux.20260101T000000Z",
		"rules-linux.20260102T000000Z",
		"rules-linux.20260102T000000Z-1",
		"rules-linux.20260103T000000Z",
		"aurora.20250101T000000Z", // other prefix
		"rules-linux.manual",      // not a backup name
	} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "rules-linux.rejected"), []byte("release=x\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	removed, err := pruneBackups(dir, "rules-linux", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 {
		t.Fatalf("removed = %v, want the 2 oldest", removed)
	}
	want := []string{
		"aurora.20250101T000000Z",
		"rules-linux.20260102T000000Z-1",
		"rules-linux.20260103T000000Z",
		"rules-linux.manual",
		"rules-linux.rejected",
	}
	if got := dirNames(t, dir); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("left %v, want %v", got, want)
	}
}

func TestBackupOrderWithinOneSecond(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Sequence numbers sort as numbers, and a new backup sorts last even when
	// the first name of its second was pruned already.
	var made []string
	for i := 0; i < 12; i++ {
		entry, err := newBackupEntry(dir, "aurora")
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, entry)
		if _, err := pruneBackups(dir, "aurora", 2); err != nil {
			t.Fatal(err)
		}
	}
	got, err := listBackups(dir, "aurora")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != made[10] || got[1] != made[11] {
		t.Fatalf("backups = %v, want the last two made: %v", got, made[10:])
	}
}

func TestKeepBackupsMustBePositive(t *testing.T) {
	t.Parallel()
	_, err := runUpdateSignatures(context.Background(), signaturesOptions{RulesDir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "--keep-backups") {
		t.Fatalf("error = %v, want a --keep-backups error", err)
	}
}

func TestDefaultBackupDir(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"/opt/aurora-linux/sigma-rules/rules/linux": "/opt/aurora-linux/backup",
		"/opt/aurora-linux/aurora":                  "/opt/aurora-linux/backup",
		"/etc/aurora/rules":                         "/etc/aurora/backup",
	}
	for target, want := range cases {
		if got := defaultBackupDir(target); got != want {
			t.Errorf("defaultBackupDir(%q) = %q, want %q", target, got, want)
		}
	}
}

func TestCheckRuleSet(t *testing.T) {
	t.Parallel()
	write := func(files map[string]string) string {
		dir := t.TempDir()
		for name, content := range files {
			p := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	res, err := checkRuleSet(write(map[string]string{"a.yml": sigmaRule("a"), "sub/b.yml": sigmaRule("b"), "c.yml": brokenRule}))
	if err != nil {
		t.Fatalf("checkRuleSet() error = %v", err)
	}
	if res.Files != 3 || res.NotLoaded != 1 {
		t.Fatalf("checkRuleSet() = %+v, want 3 files, 1 not loaded", res)
	}

	if _, err := checkRuleSet(write(map[string]string{"c.yml": brokenRule})); err == nil {
		t.Fatal("checkRuleSet() accepted a set in which no rule loads")
	}
	if _, err := checkRuleSet(t.TempDir()); err == nil {
		t.Fatal("checkRuleSet() accepted an empty set")
	}
}

func TestGuardRuleLoadRecoversPanic(t *testing.T) {
	t.Parallel()
	_, err := guardRuleLoad(func() (ruleSetCheck, error) {
		panic("index out of range")
	})
	if err == nil || !strings.Contains(err.Error(), "crashed: index out of range") {
		t.Fatalf("guardRuleLoad() error = %v", err)
	}
}

// --clear-rejected forgets a rolled-back release: the maintenance job uses it
// when the binary, not the rules, turned out to be the cause.
func TestUpdateSignaturesClearRejected(t *testing.T) {
	t.Parallel()
	f, srv := newFakeReleases(t)
	rulesDir, backupDir := sigmaLayout(t)
	opts := sigOpts(srv, rulesDir)

	f.setSigma("r1", map[string]string{"rules/linux/a.yml": sigmaRule("a")})
	mustUpdateSignatures(t, opts, outcomeInstalled)
	f.setSigma("r2", map[string]string{"rules/linux/b.yml": sigmaRule("b")})
	mustUpdateSignatures(t, opts, outcomeInstalled)
	rollback := opts
	rollback.Rollback = true
	mustUpdateSignatures(t, rollback, outcomeRolledBack)
	mustUpdateSignatures(t, opts, outcomeUnchanged)

	clear := opts
	clear.ClearRejected = true
	mustUpdateSignatures(t, clear, outcomeCleared)
	if _, err := os.Stat(filepath.Join(backupDir, rulesBackupPrefix(rulesDir)+rejectedSuffix)); !os.IsNotExist(err) {
		t.Fatalf("rejection marker still there: %v", err)
	}
	mustUpdateSignatures(t, opts, outcomeInstalled)
	if got := dirNames(t, rulesDir); len(got) != 1 || got[0] != "b.yml" {
		t.Fatalf("rules dir = %v, want r2's rules", got)
	}
	// Nothing to forget: not an error.
	mustUpdateSignatures(t, clear, outcomeCleared)
}

// If the new rules cannot be moved into place and the old ones cannot be
// moved back either, the backup holding the old rules is kept.
// Not parallel: it replaces renameDir.
func TestInstallRulesKeepsBackupWhenRestoreFails(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "rules")
	targetDir := filepath.Join(parent, "linux")
	backupDir := filepath.Join(root, "backup")
	source := filepath.Join(root, "new")
	for _, d := range []string{targetDir, source} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(targetDir, "old.yml"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "new.yml"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The old rules have moved to the backup; then both the rename of the
	// new rules into place and the move back of the old ones fail.
	sourcePath := filepath.Join(parent, sourceFileName)
	t.Cleanup(func() { renameDir = os.Rename })
	renameDir = func(string, string) error { return errors.New("injected rename failure") }
	_, err := installRulesWithBackup(source, targetDir, sourcePath, backupDir)
	if err == nil || !strings.Contains(err.Error(), "restoring the old rules also failed") {
		t.Fatalf("err = %v", err)
	}
	backups, lerr := listBackups(backupDir, rulesBackupPrefix(targetDir))
	if lerr != nil || len(backups) != 1 {
		t.Fatalf("backups = %v, %v", backups, lerr)
	}
	if got := readFileString(t, filepath.Join(backups[0], "linux", "old.yml")); got != "old" {
		t.Fatalf("old rules not kept in the backup: %q", got)
	}
}

// Staging and set-aside directories left by a killed run are removed once
// they are old; a fresh one may belong to a run in progress.
func TestRemoveStaleWorkDirs(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := filepath.Join(root, "linux")
	old := time.Now().Add(-2 * staleWorkDirAge)
	for _, name := range []string{"linux.new.20260101T000000Z", "linux.rollback.20260101T000000Z", "linux.new.fresh", "other"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if name != "linux.new.fresh" {
			if err := os.Chtimes(filepath.Join(root, name), old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	removeStaleWorkDirs(target)
	got := dirNames(t, root)
	if strings.Join(got, ",") != "linux.new.fresh,other" {
		t.Fatalf("left %v", got)
	}
}
