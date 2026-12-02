package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// defaultKeepBackups is how many backups update-signatures and
	// upgrade-aurora keep of the rules and of the binary.
	defaultKeepBackups = 3
	// sourceFileName records where the installed rules came from.
	sourceFileName = "SOURCE.txt"
	// rejectedSuffix names the file, next to the backups, that records the
	// version the last rollback removed, so it is not installed again.
	rejectedSuffix = ".rejected"
)

// backupStamp matches the suffix of a backup name: a UTC timestamp, with a
// sequence number when several backups are made in the same second.
var backupStamp = regexp.MustCompile(`^(\d{8}T\d{6}Z)(?:-(\d{1,6}))?$`)

// backupEntry is one backup: <dir>/<prefix>.<stamp>[-<seq>].
type backupEntry struct {
	path  string
	stamp string
	seq   int
}

func (b backupEntry) before(o backupEntry) bool {
	if b.stamp != o.stamp {
		return b.stamp < o.stamp
	}
	return b.seq < o.seq
}

// defaultBackupDir is where backups of target go when --backup-dir is not
// given: a "backup" directory next to the sigma-rules directory that holds
// target (/opt/aurora-linux/backup for the default layout), otherwise next to
// target. Backups of rules must stay out of every directory Aurora loads rules
// from: it loads rule directories recursively.
func defaultBackupDir(target string) string {
	if root := findAncestorDir(target, "sigma-rules"); root != "" {
		return filepath.Join(filepath.Dir(root), "backup")
	}
	return filepath.Join(filepath.Dir(filepath.Clean(target)), "backup")
}

// rulesBackupPrefix names the backups of a rules directory, which share the
// backup directory with the binary's.
func rulesBackupPrefix(rulesDir string) string {
	return "rules-" + filepath.Base(filepath.Clean(rulesDir))
}

// binaryBackupPrefix names the backups of a binary.
func binaryBackupPrefix(installPath string) string {
	return filepath.Base(filepath.Clean(installPath))
}

// signatureSourcePath is the SOURCE.txt that describes the rules in rulesDir:
// in the sigma-rules directory above it, otherwise next to it.
func signatureSourcePath(rulesDir string) string {
	if root := findAncestorDir(rulesDir, "sigma-rules"); root != "" {
		return filepath.Join(root, sourceFileName)
	}
	return filepath.Join(filepath.Dir(filepath.Clean(rulesDir)), sourceFileName)
}

// newBackupEntry creates an empty directory <dir>/<prefix>.<timestamp> for one
// backup and returns its path. Its name sorts after every backup made in the
// same second, also after older ones were pruned.
func newBackupEntry(dir, prefix string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("creating backup directory %q: %w", dir, err)
	}
	existing, err := readBackups(dir, prefix)
	if err != nil {
		return "", err
	}
	stamp := timestampSuffix()
	seq := 0
	for _, b := range existing {
		if b.stamp == stamp && b.seq >= seq {
			seq = b.seq + 1
		}
	}
	for ; seq < 1000; seq++ {
		name := prefix + "." + stamp
		if seq > 0 {
			name = fmt.Sprintf("%s.%s-%d", prefix, stamp, seq)
		}
		entry := filepath.Join(dir, name)
		err := os.Mkdir(entry, 0o755)
		if err == nil {
			return entry, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("creating backup %q: %w", entry, err)
		}
	}
	return "", fmt.Errorf("creating backup in %q: too many backups named %s.%s", dir, prefix, stamp)
}

// readBackups returns the backups named <prefix>.<timestamp> in dir, oldest
// first. A missing dir has none.
func readBackups(dir, prefix string) ([]backupEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading backup directory %q: %w", dir, err)
	}
	var out []backupEntry
	for _, e := range entries {
		suffix, ok := strings.CutPrefix(e.Name(), prefix+".")
		if !ok || !e.IsDir() {
			continue
		}
		m := backupStamp.FindStringSubmatch(suffix)
		if m == nil {
			continue
		}
		b := backupEntry{path: filepath.Join(dir, e.Name()), stamp: m[1]}
		if m[2] != "" {
			b.seq, _ = strconv.Atoi(m[2])
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].before(out[j]) })
	return out, nil
}

// listBackups returns the paths of the backups named prefix in dir, oldest
// first.
func listBackups(dir, prefix string) ([]string, error) {
	backups, err := readBackups(dir, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(backups))
	for _, b := range backups {
		out = append(out, b.path)
	}
	return out, nil
}

// pruneBackups deletes all but the newest keep backups named prefix in dir and
// returns the ones it deleted.
func pruneBackups(dir, prefix string, keep int) ([]string, error) {
	backups, err := listBackups(dir, prefix)
	if err != nil {
		return nil, err
	}
	var removed []string
	for len(backups) > keep {
		if err := os.RemoveAll(backups[0]); err != nil {
			return removed, fmt.Errorf("removing old backup %q: %w", backups[0], err)
		}
		removed = append(removed, backups[0])
		backups = backups[1:]
	}
	return removed, nil
}

// newestBackupWith returns the newest backup named prefix in dir that contains
// member, or "" if there is none.
func newestBackupWith(dir, prefix, member string, wantDir bool) (string, error) {
	backups, err := listBackups(dir, prefix)
	if err != nil {
		return "", err
	}
	for i := len(backups) - 1; i >= 0; i-- {
		info, err := os.Lstat(filepath.Join(backups[i], member))
		if err == nil && info.IsDir() == wantDir && (wantDir || info.Mode().IsRegular()) {
			return backups[i], nil
		}
	}
	return "", nil
}

// renameDir moves the staged or the backed-up rules into place; tests replace
// it to make that fail.
var renameDir = os.Rename

// installRulesWithBackup replaces targetDir with a copy of sourceDir. The rules
// it replaces move to a new backup in backupDir, together with a copy of the
// SOURCE.txt at sourcePath that describes them. It returns the backup ("" if
// targetDir did not exist).
func installRulesWithBackup(sourceDir, targetDir, sourcePath, backupDir string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(targetDir), 0o755); err != nil {
		return "", fmt.Errorf("creating target parent directory: %w", err)
	}

	removeStaleWorkDirs(targetDir)
	stageDir := fmt.Sprintf("%s.new.%s", targetDir, timestampSuffix())
	_ = os.RemoveAll(stageDir)
	if err := copyDir(sourceDir, stageDir); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", err
	}

	backupPath := ""
	member := filepath.Base(filepath.Clean(targetDir))
	if _, err := os.Stat(targetDir); err == nil {
		entry, err := newBackupEntry(backupDir, rulesBackupPrefix(targetDir))
		if err != nil {
			_ = os.RemoveAll(stageDir)
			return "", err
		}
		if data, err := os.ReadFile(sourcePath); err == nil {
			if err := os.WriteFile(filepath.Join(entry, sourceFileName), data, 0o644); err != nil {
				_ = os.RemoveAll(stageDir)
				_ = os.RemoveAll(entry)
				return "", fmt.Errorf("saving %s in backup: %w", sourcePath, err)
			}
		}
		if err := os.Rename(targetDir, filepath.Join(entry, member)); err != nil {
			_ = os.RemoveAll(stageDir)
			_ = os.RemoveAll(entry)
			return "", fmt.Errorf("moving %q to backup %q (the backup directory must be on the same file system): %w", targetDir, entry, err)
		}
		backupPath = entry
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = os.RemoveAll(stageDir)
		return "", fmt.Errorf("checking existing target directory %q: %w", targetDir, err)
	}

	if err := renameDir(stageDir, targetDir); err != nil {
		_ = os.RemoveAll(stageDir)
		if backupPath != "" {
			if rerr := renameDir(filepath.Join(backupPath, member), targetDir); rerr != nil {
				// Keep the backup: it holds the only copy of the old rules.
				return "", fmt.Errorf("installing new directory: %w; restoring the old rules also failed (%v), they are in %s",
					err, rerr, backupPath)
			}
			_ = os.RemoveAll(backupPath)
		}
		return "", fmt.Errorf("installing new directory: %w", err)
	}

	return backupPath, nil
}

// rollbackRules puts the newest backup of targetDir in backupDir back in
// place, together with the SOURCE.txt saved with it, and deletes the rules it
// replaces. Unless --force is given, the release those rules came from is not
// installed again. It returns the backup it restored.
func rollbackRules(targetDir, sourcePath, backupDir string) (string, error) {
	prefix := rulesBackupPrefix(targetDir)
	member := filepath.Base(filepath.Clean(targetDir))
	entry, err := newestBackupWith(backupDir, prefix, member, true)
	if err != nil {
		return "", err
	}
	if entry == "" {
		return "", fmt.Errorf("no backup of %s in %s to roll back to", targetDir, backupDir)
	}

	rejected, hasRejected := readSignatureSource(sourcePath)

	removeStaleWorkDirs(targetDir)
	asideDir := fmt.Sprintf("%s.rollback.%s", targetDir, timestampSuffix())
	hadTarget := false
	if _, err := os.Lstat(targetDir); err == nil {
		if err := os.Rename(targetDir, asideDir); err != nil {
			return "", fmt.Errorf("moving %q aside: %w", targetDir, err)
		}
		hadTarget = true
	}
	if err := os.Rename(filepath.Join(entry, member), targetDir); err != nil {
		if hadTarget {
			_ = os.Rename(asideDir, targetDir)
		}
		return "", fmt.Errorf("restoring %q from %q: %w", targetDir, entry, err)
	}
	if hadTarget {
		_ = os.RemoveAll(asideDir)
	}

	// SOURCE.txt must describe the restored rules, or the next update would
	// take them for the release that was just rolled back.
	if data, err := os.ReadFile(filepath.Join(entry, sourceFileName)); err == nil {
		if err := os.WriteFile(sourcePath, data, 0o644); err != nil {
			return entry, fmt.Errorf("restoring %s: %w", sourcePath, err)
		}
	} else if err := os.Remove(sourcePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return entry, fmt.Errorf("removing %s: %w", sourcePath, err)
	}
	_ = os.RemoveAll(entry)

	if hasRejected {
		marker := filepath.Join(backupDir, prefix+rejectedSuffix)
		if err := os.WriteFile(marker, []byte(rejected.release().format()), 0o644); err != nil {
			return entry, fmt.Errorf("writing %s: %w", marker, err)
		}
	}
	return entry, nil
}

// installBinaryWithBackup installs sourceBinary at installPath. It copies the
// binary there first and runs check on that copy, if check is not nil, so that
// a binary that does not run on this host is refused while the old one is
// still in place. The old binary is copied to a new backup in backupDir, and
// the new one replaces it in one rename. It returns the backup copy ("" if
// there was no binary at installPath).
func installBinaryWithBackup(sourceBinary, installPath, backupDir string, check func(path string) error) (string, error) {
	if err := os.MkdirAll(filepath.Dir(installPath), 0o755); err != nil {
		return "", fmt.Errorf("creating install directory: %w", err)
	}

	stagePath := installPath + ".new"
	if err := copyFile(sourceBinary, stagePath, 0o755); err != nil {
		_ = os.Remove(stagePath)
		return "", err
	}
	if check != nil {
		if err := check(stagePath); err != nil {
			_ = os.Remove(stagePath)
			return "", err
		}
	}

	backupPath := ""
	if info, err := os.Stat(installPath); err == nil {
		entry, err := newBackupEntry(backupDir, binaryBackupPrefix(installPath))
		if err != nil {
			_ = os.Remove(stagePath)
			return "", err
		}
		backupPath = filepath.Join(entry, binaryBackupPrefix(installPath))
		if err := copyFile(installPath, backupPath, info.Mode().Perm()); err != nil {
			_ = os.Remove(stagePath)
			_ = os.RemoveAll(entry)
			return "", fmt.Errorf("creating backup %q: %w", backupPath, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = os.Remove(stagePath)
		return "", fmt.Errorf("checking existing install path %q: %w", installPath, err)
	}

	if err := os.Rename(stagePath, installPath); err != nil {
		_ = os.Remove(stagePath)
		return "", fmt.Errorf("installing new binary: %w", err)
	}
	return backupPath, nil
}

// rollbackBinary puts the newest backup of installPath in backupDir back in
// place. Unless --force is given, the binary it replaces is not installed
// again. It returns the backup it restored.
func rollbackBinary(installPath, backupDir string) (string, error) {
	prefix := binaryBackupPrefix(installPath)
	entry, err := newestBackupWith(backupDir, prefix, prefix, false)
	if err != nil {
		return "", err
	}
	if entry == "" {
		return "", fmt.Errorf("no backup of %s in %s to roll back to", installPath, backupDir)
	}

	rejectedSum, sumErr := fileSHA256(installPath)
	if err := os.Rename(filepath.Join(entry, prefix), installPath); err != nil {
		return "", fmt.Errorf("restoring %q from %q: %w", installPath, entry, err)
	}
	_ = os.RemoveAll(entry)

	if sumErr == nil {
		marker := filepath.Join(backupDir, prefix+rejectedSuffix)
		if err := os.WriteFile(marker, []byte("sha256="+rejectedSum+"\n"), 0o644); err != nil {
			return entry, fmt.Errorf("writing %s: %w", marker, err)
		}
	}
	return entry, nil
}

// staleWorkDirAge is how old a staging or set-aside directory of an earlier
// run must be before it is removed: such a run was killed half-way.
const staleWorkDirAge = time.Hour

// removeStaleWorkDirs removes the <target>.new.* and <target>.rollback.*
// directories that runs killed half-way left next to targetDir, where a
// --rules directory one level up would load them.
func removeStaleWorkDirs(targetDir string) {
	for _, kind := range []string{".new.", ".rollback."} {
		matches, _ := filepath.Glob(targetDir + kind + "*")
		for _, m := range matches {
			if info, err := os.Lstat(m); err == nil && info.IsDir() && time.Since(info.ModTime()) > staleWorkDirAge {
				_ = os.RemoveAll(m)
			}
		}
	}
}

// clearRejected removes the mark a rollback left for prefix, so that the
// version it removed is installed again.
func clearRejected(backupDir, prefix string, dryRun bool) (updateOutcome, error) {
	marker := filepath.Join(backupDir, prefix+rejectedSuffix)
	if dryRun {
		fmt.Printf("[dry-run] Would remove %s\n", marker)
		return outcomeDryRun, nil
	}
	switch err := os.Remove(marker); {
	case err == nil:
		fmt.Printf("Removed %s: the version it names will be installed again\n", marker)
	case errors.Is(err, fs.ErrNotExist):
		fmt.Printf("No rolled-back version recorded (%s)\n", marker)
	default:
		return 0, fmt.Errorf("removing %s: %w", marker, err)
	}
	return outcomeCleared, nil
}

// rejectedBinary reports whether the binary with the given SHA-256 was
// removed by a rollback.
func rejectedBinary(backupDir, prefix, sum string) bool {
	data, err := os.ReadFile(filepath.Join(backupDir, prefix+rejectedSuffix))
	if err != nil {
		return false
	}
	return parseKeyValues(data)["sha256"] == sum
}

// rejectedSignatures returns the release a rollback removed from the rules
// directory with this prefix.
func rejectedSignatures(backupDir, prefix string) (signatureSource, bool) {
	return readSignatureSource(filepath.Join(backupDir, prefix+rejectedSuffix))
}

// signatureSource is what SOURCE.txt records about an installed rule set.
type signatureSource struct {
	Repo         string
	Release      string
	Archive      string
	IncludedPath string
	// RulesSHA256 is treeSHA256 of the rules directory as installed.
	RulesSHA256 string
}

// release returns s without the digest: the release and the part of it that
// was installed.
func (s signatureSource) release() signatureSource {
	s.RulesSHA256 = ""
	return s
}

// sameRelease reports whether s and o name the same release, archive and
// included paths.
func (s signatureSource) sameRelease(o signatureSource) bool {
	return s.Release != "" && s.release() == o.release()
}

func (s signatureSource) format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "repo=%s\nrelease=%s\narchive=%s\n", s.Repo, s.Release, s.Archive)
	fmt.Fprintf(&b, "included_path=%s\n", s.IncludedPath)
	if s.RulesSHA256 != "" {
		fmt.Fprintf(&b, "rules_sha256=%s\n", s.RulesSHA256)
	}
	return b.String()
}

// readSignatureSource reads a SOURCE.txt. ok is false if it is missing or
// names no release.
func readSignatureSource(path string) (signatureSource, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return signatureSource{}, false
	}
	kv := parseKeyValues(data)
	s := signatureSource{
		Repo:         kv["repo"],
		Release:      kv["release"],
		Archive:      kv["archive"],
		IncludedPath: kv["included_path"],
		RulesSHA256:  kv["rules_sha256"],
	}
	return s, s.Release != ""
}

// parseKeyValues parses key=value lines.
func parseKeyValues(data []byte) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			kv[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return kv
}

// treeSHA256 digests the paths and contents of the regular files below dir,
// and returns how many there are.
func treeSHA256(dir string) (string, int, error) {
	type file struct{ rel, sum string }
	var files []file
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return err
		}
		files = append(files, file{filepath.ToSlash(rel), sum})
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s\x00%s\n", f.rel, f.sum)
	}
	return hex.EncodeToString(h.Sum(nil)), len(files), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("reading %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
