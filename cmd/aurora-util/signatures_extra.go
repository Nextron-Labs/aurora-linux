package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v2"
)

const (
	// defaultSourceSubdir is the archive folder update-signatures installs by default.
	defaultSourceSubdir = "rules/linux"
	// otherLinuxDest is where Linux-tagged rules found outside the source
	// subdir are placed inside the rules directory, keeping their archive path
	// (for example linux-tagged/rules-emerging-threats/2025/...). Aurora loads
	// rule directories recursively.
	otherLinuxDest = "linux-tagged"
	// maxRuleFileBytes bounds how much of one archive entry is read to classify it.
	maxRuleFileBytes = 4 << 20
)

// ruleHeader is the part of a Sigma rule needed to decide whether to keep it.
type ruleHeader struct {
	Status    string `yaml:"status"`
	Logsource struct {
		Product string `yaml:"product"`
	} `yaml:"logsource"`
}

// isLinuxRule reports whether data is a Sigma rule with logsource product
// "linux" that is not deprecated or unsupported. Unparseable files are not.
func isLinuxRule(data []byte) bool {
	var rule ruleHeader
	if err := yaml.Unmarshal(data, &rule); err != nil {
		return false
	}
	if strings.ToLower(strings.TrimSpace(rule.Logsource.Product)) != "linux" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rule.Status)) {
	case "deprecated", "unsupported":
		return false
	}
	return true
}

// inRetiredDir reports whether an archive path lies in a deprecated/ or
// unsupported/ folder, which SigmaHQ uses for rules that should not be loaded.
func inRetiredDir(entry string) bool {
	for _, part := range strings.Split(entry, "/") {
		if part == "deprecated" || part == "unsupported" {
			return true
		}
	}
	return false
}

// destPathForArchiveEntry returns the path of an archive entry relative to the
// archive's rules root, so tarballs ("sigma-abc123/rules-x/...") and zips
// ("rules-x/...") give the same result.
func destPathForArchiveEntry(entry string) string {
	entry = path.Clean(strings.TrimPrefix(entry, "/"))
	parts := strings.Split(entry, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, "rules") {
			return path.Join(parts[i:]...)
		}
	}
	return entry
}

// forEachArchiveFile calls fn for every regular file in a zip or tar.gz archive.
func forEachArchiveFile(archivePath string, fn func(name string, r io.Reader) error) error {
	format, err := detectArchiveFormat(archivePath)
	if err != nil {
		return err
	}
	switch format {
	case "zip":
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("opening zip archive %q: %w", archivePath, err)
		}
		defer zr.Close()
		for _, file := range zr.File {
			if file.FileInfo().IsDir() {
				continue
			}
			rc, err := file.Open()
			if err != nil {
				return fmt.Errorf("opening zip entry %q: %w", file.Name, err)
			}
			err = fn(file.Name, rc)
			_ = rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	case "tar.gz":
		f, err := os.Open(archivePath)
		if err != nil {
			return fmt.Errorf("opening archive %q: %w", archivePath, err)
		}
		defer f.Close()
		gzr, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("opening gzip stream: %w", err)
		}
		defer gzr.Close()
		tr := tar.NewReader(gzr)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return fmt.Errorf("reading tar archive: %w", err)
			}
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			if err := fn(hdr.Name, tr); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported archive format for %s", archivePath)
	}
}

// stageOtherLinuxRules crawls every rule in the archive and copies those with
// logsource product "linux" into <stagedRules>/linux-tagged, keeping their
// archive path. Everything under sourceSubdir is skipped, since it is installed
// in full by the normal extraction, as are deprecated and unsupported rules. It
// returns the number of rule files staged.
func stageOtherLinuxRules(archivePath, sourceSubdir, stagedRules string) (int, error) {
	dest := filepath.Join(stagedRules, otherLinuxDest)
	staged := 0
	err := forEachArchiveFile(archivePath, func(name string, r io.Reader) error {
		if !strings.HasSuffix(strings.ToLower(name), ".yml") || inRetiredDir(name) {
			return nil
		}
		if _, inSource := relFromArchiveSubdir(name, sourceSubdir); inSource {
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(r, maxRuleFileBytes))
		if err != nil {
			return fmt.Errorf("reading %q: %w", name, err)
		}
		if !isLinuxRule(data) {
			return nil
		}
		target, err := safeJoin(dest, filepath.FromSlash(destPathForArchiveEntry(name)))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("creating directory for %q: %w", target, err)
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return fmt.Errorf("writing %q: %w", target, err)
		}
		staged++
		return nil
	})
	if err != nil {
		return 0, err
	}
	return staged, nil
}

// preferAllRulesAsset returns the name of the release's "all rules" archive, if
// it has one. The rules outside rules/ are only in that archive, and an archive
// picked just by order in the release could be sigma_core.zip.
func preferAllRulesAsset(release githubRelease) string {
	for _, asset := range release.Assets {
		name := strings.ToLower(asset.Name)
		if strings.Contains(name, "all_rules") && isArchiveName(name) {
			return asset.Name
		}
	}
	return ""
}

// includeOtherLinuxRules reports whether Linux-tagged rules from outside the
// source subdir should be installed. An explicit flag value always wins. By
// default they are included, except when --source-subdir was changed away from
// rules/linux, where adding them would surprise the user.
func (o signaturesOptions) includeOtherLinuxRules() bool {
	if o.IncludeOtherLinuxSet {
		return o.IncludeOtherLinux
	}
	return o.IncludeOtherLinux && path.Clean(strings.Trim(o.SourceSubdir, "/")) == defaultSourceSubdir
}
