package main

import (
	"context"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	sigmaconsumer "github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
)

// binaryCheckTimeout bounds how long the new binary may take to print its
// version.
const binaryCheckTimeout = 30 * time.Second

// ruleSetCheck is the result of loading a rule set with Aurora's Sigma loader.
type ruleSetCheck struct {
	// Files is the number of rule files (*.yml) the loader reads.
	Files int
	// NotLoaded is the number of rule files it could not load, broken or
	// using an unsupported construct. Each is named in a warning.
	NotLoaded int
}

// checkRuleSet loads the rules in dir with the Sigma consumer the daemon uses
// (all levels, auditd rules active) and fails if the loader fails or panics, or
// if no rule loads. Rules that do not load are named in warnings and counted;
// the daemon skips them, except with --strict-rules.
func checkRuleSet(dir string) (ruleSetCheck, error) {
	return guardRuleLoad(func() (ruleSetCheck, error) {
		files, err := countRuleFiles(dir)
		if err != nil {
			return ruleSetCheck{}, err
		}
		consumer := sigmaconsumer.New(sigmaconsumer.Config{MinLevel: "info"})
		if err := consumer.InitializeWithRules([]string{dir}); err != nil {
			return ruleSetCheck{}, err
		}
		return ruleSetCheck{Files: files, NotLoaded: consumer.FailedRules()}, nil
	})
}

// guardRuleLoad runs load and turns a panic in it into an error: a rule that
// crashes the loader must stop the update, not aurora-util.
func guardRuleLoad(load func() (ruleSetCheck, error)) (res ruleSetCheck, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = ruleSetCheck{}, fmt.Errorf("the Sigma rule loader crashed: %v", r)
		}
	}()
	return load()
}

// countRuleFiles counts the files the Sigma loader reads: every file below dir
// whose name ends in "yml".
func countRuleFiles(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && strings.HasSuffix(p, "yml") {
			n++
		}
		return nil
	})
	return n, err
}

// checkBinaryRuns runs path --version, so that a binary that cannot run on this
// host (another architecture, a truncated download) is refused before it
// replaces the working one. It returns what the binary printed.
func checkBinaryRuns(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, binaryCheckTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return "", fmt.Errorf("the new binary does not run: %s --version: %w (output: %s)", path, err, text)
		}
		return "", fmt.Errorf("the new binary does not run: %s --version: %w", path, err)
	}
	return text, nil
}
