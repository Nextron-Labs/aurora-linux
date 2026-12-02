// Modified by Nextron Systems GmbH, 2026. Original: github.com/markuskont/go-sigma-rule-engine v0.3.0 (Apache-2.0). See README.md.

package sigma

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
)

// Config is used as argument to creating a new ruleset
type Config struct {
	// root directory for recursive rule search
	// rules must be readable files with "yml" suffix
	Directory []string
	// by default, a rule parse fail will simply increment Ruleset.Failed counter when failing to
	// parse yaml or rule AST
	// this parameter will cause an early error return instead
	FailOnRuleParse, FailOnYamlParse bool
	// by default, we will collapse whitespace for both rules and data of non-regex rules and non-regex compared data
	//setthig this to true turns that behavior off
	NoCollapseWS bool
}

func (c Config) validate() error {
	if c.Directory == nil || len(c.Directory) == 0 {
		return fmt.Errorf("missing root directory for sigma rules")
	}
	for _, dir := range c.Directory {
		info, err := os.Stat(dir)
		if os.IsNotExist(err) {
			return fmt.Errorf("%s does not exist", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
	}
	return nil
}

// Ruleset is a collection of rules
type Ruleset struct {
	Rules []*Tree
	root  []string

	Total, Ok, Failed, Unsupported int

	// Skipped names every rule file that did not load and says why. It has one
	// entry per file counted in Failed or Unsupported, sorted by path. A
	// directory below a root that cannot be listed is an entry too, counted
	// in Failed and Total.
	// Aurora patch: upstream only reports the counts.
	Skipped []SkippedRule
}

// SkippedRule describes a rule file that did not load.
type SkippedRule struct {
	// Path is the rule file, or a directory that cannot be listed.
	Path string
	// ID and Title come from the rule, and are empty if the file is not valid YAML.
	ID, Title string
	// Reason is a one-line explanation.
	Reason string
	// Unsupported is true if the rule uses a construct the engine does not
	// support (counted in Ruleset.Unsupported), false if it is broken (counted
	// in Ruleset.Failed).
	Unsupported bool
}

// oneLine collapses an error message to a single line.
func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// buildTree is NewTree; tests replace it to simulate a parser bug.
var buildTree = NewTree

// newTreeRecovered builds the tree of one rule and returns a panic in the
// parser as an error, so that a parser bug skips the rule instead of stopping
// the program that loads the rules. Aurora patch.
func newTreeRecovered(raw RuleHandle) (tree *Tree, err error) {
	defer func() {
		if p := recover(); p != nil {
			tree, err = nil, fmt.Errorf("internal error in the rule parser: %v", p)
		}
	}()
	return buildTree(raw)
}

// NewRuleset instanciates a Ruleset object
func NewRuleset(c Config) (*Ruleset, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	var fail, unsupp, unlisted int
	var skipped []SkippedRule
	files, err := NewRuleFileList(c.Directory)
	if err != nil {
		// Aurora patch: a directory below a root that cannot be listed is
		// reported like a rule that did not load, and counted in Total.
		e, ok := err.(ErrBulkReadDir)
		if !ok {
			return nil, err
		}
		unlisted = len(e.Errs)
		fail += unlisted
		for _, de := range e.Errs {
			reason := oneLine(de.Err)
			var pe *fs.PathError
			if errors.As(de.Err, &pe) {
				reason = oneLine(pe.Err)
			}
			skipped = append(skipped, SkippedRule{Path: de.Path, Reason: "cannot list directory: " + reason})
		}
	}
	rules, err := NewRuleList(files, !c.FailOnYamlParse, c.NoCollapseWS)
	if err != nil {
		switch e := err.(type) {
		case ErrBulkParseYaml:
			fail += len(e.Errs)
			for _, pe := range e.Errs {
				reason := "invalid YAML: " + oneLine(pe.Err)
				var readErr *fs.PathError
				if errors.As(pe.Err, &readErr) {
					reason = "cannot read file: " + oneLine(readErr.Err)
				}
				skipped = append(skipped, SkippedRule{Path: pe.Path, Reason: reason})
			}
		default:
			return nil, err
		}
	}
	set := make([]*Tree, 0)
loop:
	for _, raw := range rules {
		if raw.Multipart {
			unsupp++
			skipped = append(skipped, SkippedRule{
				Path: raw.Path, ID: raw.ID, Title: raw.Title, Unsupported: true,
				Reason: "multi-document YAML is not supported",
			})
			continue loop
		}
		tree, err := newTreeRecovered(raw)
		if err != nil {
			sk := SkippedRule{Path: raw.Path, ID: raw.ID, Title: raw.Title, Reason: oneLine(err)}
			switch err.(type) {
			case ErrUnsupportedToken, *ErrUnsupportedToken:
				unsupp++
				sk.Unsupported = true
			default:
				fail++
			}
			skipped = append(skipped, sk)
			continue loop
		}
		set = append(set, tree)
	}
	sort.SliceStable(skipped, func(i, j int) bool { return skipped[i].Path < skipped[j].Path })
	return &Ruleset{
		root:        c.Directory,
		Rules:       set,
		Failed:      fail,
		Ok:          len(set),
		Unsupported: unsupp,
		Total:       len(files) + unlisted,
		Skipped:     skipped,
	}, nil
}

func (r Ruleset) EvalAll(e Event) (Results, bool) {
	results := make(Results, 0)
	for _, rule := range r.Rules {
		if res, match := rule.Eval(e); match {
			results = append(results, *res)
		}
	}
	if len(results) > 0 {
		return results, true
	}
	return nil, false
}
