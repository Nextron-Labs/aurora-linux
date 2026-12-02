// Modified by Nextron Systems GmbH, 2026. Original: github.com/markuskont/go-sigma-rule-engine v0.3.0 (Apache-2.0). See README.md.

package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v2"
)

// RuleHandle is a meta object containing all fields from raw yaml, but is enhanced to also
// hold debugging info from the tool, such as source file path, etc
type RuleHandle struct {
	Rule

	Path         string `json:"path"`
	Multipart    bool   `json:"multipart"`
	NoCollapseWS bool   `json:"noCollapseWS"`
}

// Rule defines raw rule conforming to sigma rule specification
// https://github.com/Neo23x0/sigma/wiki/Specification
// only meant to be used for parsing yaml that matches Sigma rule definition
type Rule struct {
	Author         string   `yaml:"author" json:"author"`
	Description    string   `yaml:"description" json:"description"`
	Falsepositives []string `yaml:"falsepositives" json:"falsepositives"`
	Fields         []string `yaml:"fields" json:"fields"`
	ID             string   `yaml:"id" json:"id"`
	Level          string   `yaml:"level" json:"level"`
	Title          string   `yaml:"title" json:"title"`
	Status         string   `yaml:"status" json:"status"`
	References     []string `yaml:"references" json:"references"`

	Logsource `yaml:"logsource" json:"logsource"`
	Detection `yaml:"detection" json:"detection"`
	Tags      `yaml:"tags" json:"tags"`
}

// NewRuleList reads a list of sigma rule paths and parses them to rule objects
func NewRuleList(files []string, skip, noCollapseWS bool) ([]RuleHandle, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("missing rule file list")
	}
	errs := make([]ErrParseYaml, 0)
	rules := make([]RuleHandle, 0)
loop:
	for i, path := range files {
		data, err := ioutil.ReadFile(path)
		if err != nil {
			// Aurora patch: with skip, a file that cannot be read (a dangling
			// symlink, a directory named *.yml) is skipped like invalid YAML.
			// Upstream stopped loading all rules.
			if skip {
				errs = append(errs, ErrParseYaml{Path: path, Count: i, Err: err})
				continue loop
			}
			return nil, err
		}
		var r Rule
		if err := yaml.Unmarshal(data, &r); err != nil {
			if skip {
				errs = append(errs, ErrParseYaml{
					Path:  path,
					Count: i,
					Err:   err,
				})
				continue loop
			}
			return nil, &ErrParseYaml{Err: err, Path: path}
		}
		rules = append(rules, RuleHandle{
			Path:         path,
			Rule:         r,
			NoCollapseWS: noCollapseWS,
			// Aurora patch: count real YAML documents instead of searching
			// for "---" (URLs and block scalars may contain it).
			Multipart: yamlDocumentCount(data) > 1,
		})
	}
	return rules, func() error {
		if len(errs) > 0 {
			return ErrBulkParseYaml{Errs: errs}
		}
		return nil
	}()
}

// Logsource represents the logsource field in sigma rule
// It defines relevant event streams and is used for pre-filtering
type Logsource struct {
	Product    string `yaml:"product" json:"product"`
	Category   string `yaml:"category" json:"category"`
	Service    string `yaml:"service" json:"service"`
	Definition string `yaml:"definition" json:"definition"`
}

// Detection represents the detection field in sigma rule
// contains condition expression and identifier fields for building AST
type Detection map[string]interface{}

func (d Detection) Extract() map[string]interface{} {
	tx := make(map[string]interface{})
	for k, v := range d {
		if k != "condition" {
			tx[k] = v
		}
	}
	return tx
}

// Tags contains a metadata list for tying positive matches together with other threat intel sources
// For example, for attaching MITRE ATT&CK tactics or techniques to the event
type Tags []string

// Result is an object returned on positive sigma match
type Result struct {
	Tags

	ID, Title string
}

// Results should be returned when single event matches multiple rules
type Results []Result

// NewRuleFileList finds all yaml files from defined root directories
// Subtree is scanned recursively
// No file validation, other than suffix matching
//
// Aurora patch: an entry below a root that cannot be read no longer stops the
// search, and no longer panics when its Lstat failed (upstream called
// info.IsDir() on a nil info). A "*yml" entry is returned anyway, so that
// NewRuleList reports it. A directory that cannot be listed is returned in an
// ErrBulkReadDir together with the files that were found. A root that cannot
// be read is still an error.
func NewRuleFileList(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return nil, errors.New("rule directories undefined")
	}
	out := make([]string, 0)
	var unreadable []ErrReadDir
	for _, dir := range dirs {
		if err := filepath.Walk(dir, func(
			path string,
			info os.FileInfo,
			err error,
		) error {
			if err != nil {
				switch {
				case path == dir:
					return err
				case info != nil && info.IsDir():
					unreadable = append(unreadable, ErrReadDir{Path: path, Err: err})
				case strings.HasSuffix(path, "yml"):
					out = append(out, path)
				}
				return nil
			}
			if !info.IsDir() && strings.HasSuffix(path, "yml") {
				out = append(out, path)
			}
			return nil
		}); err != nil {
			return out, err
		}
	}
	if len(unreadable) > 0 {
		return out, ErrBulkReadDir{Errs: unreadable}
	}
	return out, nil
}

// yamlDocumentCount returns the number of non-empty YAML documents in data.
func yamlDocumentCount(data []byte) int {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	n := 0
	for {
		var v interface{}
		if err := dec.Decode(&v); err != nil {
			return n
		}
		if v != nil {
			n++
		}
	}
}
