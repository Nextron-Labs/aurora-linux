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
	// emergingThreatsSubdir is the archive folder whose Linux rules are added
	// to the default install. Other folders (rules-threat-hunting,
	// rules-placeholder, ...) are left out: hunting rules are too broad to
	// alert on.
	emergingThreatsSubdir = "rules-emerging-threats"
	// emergingThreatsDest is where those rules go inside the rules directory,
	// keeping their path below rules-emerging-threats (for example
	// emerging-threats/2025/Exploits/...). Aurora loads rule directories
	// recursively.
	emergingThreatsDest = "emerging-threats"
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

// stageEmergingThreatRules copies the rules below rules-emerging-threats that
// have logsource product "linux" into <stagedRules>/emerging-threats, keeping
// their path below that folder. Deprecated and unsupported rules are skipped,
// as is anything under sourceSubdir, which the normal extraction installs. It
// returns the number of rule files staged.
func stageEmergingThreatRules(archivePath, sourceSubdir, stagedRules string) (int, error) {
	dest := filepath.Join(stagedRules, emergingThreatsDest)
	staged := 0
	err := forEachArchiveFile(archivePath, func(name string, r io.Reader) error {
		if !strings.HasSuffix(strings.ToLower(name), ".yml") || inRetiredDir(name) {
			return nil
		}
		rel, inEmerging := relFromArchiveSubdir(name, emergingThreatsSubdir)
		if !inEmerging || rel == "" {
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
		target, err := safeJoin(dest, filepath.FromSlash(rel))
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

// includeEmergingThreats reports whether the Linux rules from
// rules-emerging-threats should be installed. An explicit flag value always
// wins. By default they are included, except when --source-subdir was changed
// away from rules/linux, where adding them would surprise the user.
func (o signaturesOptions) includeEmergingThreats() bool {
	if o.IncludeEmergingThreatsSet {
		return o.IncludeEmergingThreats
	}
	return o.IncludeEmergingThreats && path.Clean(strings.Trim(o.SourceSubdir, "/")) == defaultSourceSubdir
}
