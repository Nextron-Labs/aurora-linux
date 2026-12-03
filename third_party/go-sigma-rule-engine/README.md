# go-sigma-rule-engine (Aurora copy)

Sigma rule parser and match engine used by Aurora Linux
(`lib/consumer/sigma`).

- **Upstream:** [markuskont/go-sigma-rule-engine](https://github.com/markuskont/go-sigma-rule-engine) **v0.3.0**, which has had no commits for about three years.
- **License:** Apache-2.0, see [LICENSE](LICENSE), which is upstream's unchanged.

Files changed from upstream start with a `// Modified by Nextron Systems`
line. Files Aurora added start with `// Added by Nextron Systems`. Upstream's
`examples/`, `.github/`, `go.mod` and `go.sum` are not included. The package
builds as part of the Aurora module.

## Changes from upstream v0.3.0

- **Case-insensitive matching.** String values (equals, `contains`,
  `startswith`, `endswith`, wildcards and keywords) match case-insensitively,
  as the Sigma specification requires. Upstream compared them
  case-sensitively. Folding is ASCII-only, so look-alike Unicode (for example
  the Kelvin sign) cannot satisfy a filter. Regexes stay case-sensitive.
  (`ident.go`, `pattern.go`)
- **`|cased` modifier.** Matches the value case-sensitively. (`ident.go`)
- **`|re|i`, `|re|m`, `|re|s` sub-modifiers.** They become Go inline regex
  flags. They are rejected without `|re`. (`ident.go`)
- **No `/.../` regex values.** Upstream compiled a value or keyword written
  as `/.../` into a case-sensitive regex with the slashes removed. Sigma has
  no such syntax (regexes use `|re`), and SigmaHQ uses such values for paths
  (`/bin/bash -c exec 5<>/dev/tcp/`), so they are now plain values like any
  other. (`pattern.go`)
- **`|all` keyword maps.** `keywords: {'|all': [...]}` is a keyword list where
  every entry must be found, not a field selection. Upstream rejected the
  rule with "unknown rule kind". (`ident.go`)
- **Integer keywords.** A keyword list of integers (`- 0`, `- 6`) loads and
  matches a whole value, so `0` does not hit `10`. Upstream rejected it with
  `ErrInvalidKind`. (`ident.go`)
- **`selection_*` keyword lists.** An ident named `selection_*` that holds
  plain strings is a keyword list, so `all of selection_*` works with it.
  (`tree.go`)
- **Documents are counted, not searched for.** A rule counted as multi-part
  (and was skipped) when its text contained `---` anywhere, for example in a
  URL or a block scalar. It is now multi-part only if it has more than one
  YAML document. (`rule.go`)
- **`|cidr` modifier.** Matches an IP address (IPv4, IPv6, IPv4-mapped IPv6)
  inside one or more networks. An invalid network fails when the rule loads.
  (`ident.go`, `pattern.go`)
- **`not` over absent fields is true.** `selection and not filter` fires when
  the event has no field the filter tests. Upstream treated the negation as
  "not applicable", so the whole rule stayed silent. (`nodes.go`) Aurora's
  `evalBranchForEvidence` in `lib/consumer/sigma/matchdetails.go` follows the
  same rule.
- **`Ruleset.Skipped`.** Names every rule file that did not load: path, the
  rule's ID and title when it parsed, a one-line reason, and whether the rule
  was unsupported or broken. It has one entry per file counted in `Failed` or
  `Unsupported`, sorted by path. Upstream only reports the counts.
  (`ruleset.go`)
- **A broken rule file is skipped, never fatal.** A detection identifier
  without a value (`selection:` with nothing under it), an empty `-` item in
  a selection list, and `all of them` or `1 of them` in a rule without
  identifiers are load errors. Upstream panicked on the first two while
  building the error message or reflecting on `nil`, and `all of them` without
  identifiers was an empty conjunction that matched every event. A `*yml`
  file that cannot be read (a dangling symlink, a directory named `x.yml`)
  and a directory below a root that cannot be listed are entries in `Skipped`,
  counted in `Failed`. Upstream stopped loading all rules on the first one, or
  panicked when `filepath.Walk` passed a nil `FileInfo`. A root that cannot be
  read is still an error. A panic while parsing one rule, in the parser or in
  the condition lexer's goroutine, skips that rule with an "internal error"
  reason. (`errors.go`, `ident.go`, `tree.go`, `rule.go`, `ruleset.go`,
  `lexer.go`, `parser.go`)
- **`Tree.Fields`, `Tree.CanMatch`, `Tree.MissingFields`.** Static analysis of
  a rule against the fields an event source can emit. `CanMatch(known)` is
  false if the rule needs a field `known` rejects: a selection needs all its
  fields, an `or` needs one possible branch, and a negated branch is always
  satisfiable. `MissingFields(known)` lists the sorted fields that make it
  impossible and leaves out those that only appear in a negated filter.
  `Fields()` lists every field in the rule, sorted. Upstream has no such analysis.
  (`possible.go`)
- **`ContainsPattern` and `StarPattern` fast matchers.** A `|contains` value
  or a keyword without wildcards is matched with a plain substring search, and
  a value whose only wildcard is `*` (`/tmp/*.sh`, `*/bin/*sh`, `|contains`
  with a `*`) with a sequence of substring searches. Both use #20's ASCII-only
  case folding, whitespace collapsing and `|cased`, and allocate nothing. Values
  with `?`, `[]`, `{}`, a backslash, or text that is not valid UTF-8 stay on the
  glob engine, as before. On a typical command line they are 1.1 to 2.8 times
  as fast as the glob engine, depending on the pattern and whether it matches
  (`BenchmarkContainsFastVsGlob`, Apple M5 Pro). One behavior differs, and the new one is correct:
  a pattern such as `ab*ba` no longer matches `aba`, because its prefix and
  suffix cannot overlap. The glob library (gobwas) checks them separately and
  says it does. (`pattern.go`)
- **Literal prefilter: `Tree.RequiredAtoms` and `LiteralSet`.**
  `RequiredAtoms` derives from a rule a necessary condition for it to match,
  as clauses of literals ("atoms") that must occur in a field or in a keyword
  value: every `|contains`, equals, `startswith` or `endswith` value and every
  plain-text run of a wildcard value occurs in the value it matches. Regexes,
  CIDR networks, numbers, glob ranges and alternatives, and anything under a
  `not` add no condition; with whitespace collapsing, neither do literals with
  whitespace. `GlobPattern` keeps the plain-text runs of its pattern for this
  (`globLiterals`, which reads the pattern as the gobwas lexer does).
  `LiteralSet` is an Aho-Corasick automaton that reports which of many
  literals occur in a value, with the matchers' ASCII-only case folding, in
  one pass. Aurora's Sigma consumer uses both to skip rules that cannot match
  an event, so a field value is scanned once per event instead of once per
  rule and pattern. Matching itself is unchanged. (`prefilter.go`,
  `pattern.go`)
- **Tests:** `load_test.go`, `not_test.go`, `skipped_test.go`,
  `possible_test.go`, `fast_matchers_test.go` and `prefilter_test.go` are new
  and cover the changes above; `modifiers_test.go` is new. In
  `ident_test.go`, the case that tested `/.../` regex keywords now tests them
  as plain values.
  `parser_test.go` and `tree_test.go` only have comments reformatted by gofmt,
  as do a few comments in `pattern.go`.
