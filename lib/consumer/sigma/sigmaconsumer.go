package sigma

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	sigma "github.com/Nextron-Labs/aurora-linux/third_party/go-sigma-rule-engine"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

// SigmaConsumer loads Sigma rules and evaluates events against them.
type SigmaConsumer struct {
	mu sync.RWMutex

	ruleset    *sigma.Ruleset
	ruleLevels map[string]string
	ruleMeta   map[string]ruleMetadata
	minLevel   string
	minPrio    int
	noCollapse bool

	services map[string]bool
	// fieldKnown reports whether the enabled event sources can emit a field for
	// rules of a logsource service; nil disables the field check.
	fieldKnown func(service, field string) bool
	// ruleServices[i] is the lower-cased logsource service of ruleset.Rules[i]
	// ("" = no service: sees every event).
	ruleServices []string
	// ruleCategories[i] is the lower-cased logsource category of
	// ruleset.Rules[i] ("" = no category).
	ruleCategories []string
	// prefilter skips rules whose required literals an event lacks (nil: no
	// prefiltering).
	prefilter   *prefilter
	strictRules bool
	serviceHint func([]string) string
	excluded    []ExcludedRule

	// Throttling: per-rule rate limiter to prevent duplicate spam
	throttles     map[string]*rate.Limiter
	throttleMu    sync.Mutex
	throttleOn    bool
	throttleRate  rate.Limit // matches per second
	throttleBurst int

	// Output
	logger *log.Logger

	// Stats
	matches atomic.Uint64
}

const (
	secretWord  = `password|passwd|passphrase|pwd|pass|token|secret|secret[_-]?key|access[_-]?key|api[_-]?key|private[_-]?key|client[_-]?secret|credentials?`
	secretValue = `"[^"]*"|'[^']*'|[^\s"'` + "`" + `]+`

	// A written-out escape, as in printf 'x\ncurl ...': it separates words,
	// but to a regexp its letter is part of the word that follows.
	escapeSeq = `\\(?:[abefnrtv]|x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|[0-7]{1,3})`
	wordStart = `(?:\b|` + escapeSeq + `)`
	space     = `(?:\s|` + escapeSeq + `)`
)

var (
	sensitiveValueFieldNames = []string{
		"password", "passwd", "secret", "token", "api_key", "apikey",
	}
	// secretWord: names whose value is a credential.
	// secretValue: a bare, double-quoted or single-quoted value.
	// The name must be a whole word (optionally prefixed, db_password):
	// "bypass=" or "compass:" are not credentials.
	cmdlineInlineSecretPattern = regexp.MustCompile(`(?i)(^|[^a-z0-9_-]|` + escapeSeq + `)((?:[a-z0-9]+[_-])*(?:` + secretWord + `))(\s*[:=]\s*)(` + secretValue + `)`)
	cmdlineFlagSecretPattern   = regexp.MustCompile(`(?i)(^|` + space + `)(--?(?:[a-z0-9]+[_-])*(?:` + secretWord + `))(\s+|=)(` + secretValue + `)`)
	// A value with whitespace and shell syntax is code, not a credential.
	codeLikeValue = regexp.MustCompile("\\s.*[;|&`<>]|[;|&`<>].*\\s|\\$\\(")
	// https://user:password@host
	urlCredentialPattern = regexp.MustCompile(`(?i)(` + wordStart + `[a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)@`)
	// Authorization: Bearer/Basic/Token <credential>
	authHeaderPattern = regexp.MustCompile(`(?i)(` + wordStart + `authorization\s*[:=]\s*(?:bearer|basic|token|negotiate)\s+)(\S+)`)
	// curl -u user:pass / --user user:pass / smbclient -U user%pass
	userPassFlagPattern = regexp.MustCompile(`(` + space + `(?:-u|--user|-U|--proxy-user)(?:\s+|=))([^\s:%]+[:%])(\S+)`)
	// date -u +%H:%M:%S has the same form, but is a time format.
	dateFormatPattern = regexp.MustCompile(`-u\s+[\\"']*\+[\\"']*%`)
	// AWS_SECRET_ACCESS_KEY=..., GITHUB_TOKEN=..., DB_PASSWORD=..., SSHPASS=...
	envSecretPattern = regexp.MustCompile(`\b([A-Za-z0-9_]*(?i:secret|token|passw(?:or)?d|sshpass|api_?key|access_?key|private_?key|credential)[A-Za-z0-9_]*=)(` + secretValue + `)`)
	// mysql -pSECRET, mysqldump --password... (attached short option)
	attachedPasswordPattern = regexp.MustCompile(`(?i)(` + wordStart + `(?:mysql\w*|mariadb\w*)\b.*?\s-p)([^\s"'` + "`" + `]\S*)`)
	// redis-cli -a SECRET
	toolPasswordPattern = regexp.MustCompile(`(?i)(` + wordStart + `redis-cli\b.*?\s-a\s+)(\S+)`)
	// sshpass -pSECRET, sshpass -v -p SECRET. Only among sshpass's own options:
	// behind the command it runs, -p is that command's (ssh -p 2222).
	sshpassPattern = regexp.MustCompile(wordStart + `sshpass(?:\s+-[vhe]*(?:[vhe]|[fd]\s*\S+|P\s*(?:"[^"]*"|'[^']*'|\S+(?:\s+[^\s-]\S*)*?)))*` +
		`\s+-[vhe]*p\s*("[^"]*"|'[^']*'|\S+)`)
	// curl -b/--cookie "session=SECRET; id=SECRET", --oauth2-bearer SECRET.
	// Flags are case-sensitive: -B takes no value. Cookies may hold several
	// name=value pairs, unquoted in a command line Aurora joined from argv.
	curlPattern           = regexp.MustCompile(wordStart + `curl\b`)
	curlSecretFlagPattern = regexp.MustCompile(`(\s(?:-b\s*|(?:--cookie|--oauth2-bearer)(?:\s+|=)))("[^"]*"|'[^']*'|[^\s;]+(?:;\s*[^\s;=]+=[^\s;]*)*;?)`)
)

// Config holds configuration for the Sigma consumer.
type Config struct {
	RuleDirs      []string // directories containing Sigma YAML rules
	Logger        *log.Logger
	ThrottleRate  float64 // max matches per rule per second (0 = no throttle)
	ThrottleBurst int     // burst size for throttle
	MinLevel      string  // minimum Sigma level to load (info, low, medium, high, critical)
	NoCollapseWS  bool    // disable sigma whitespace collapsing during pattern matching

	// LogsourceServices lists the Sigma logsource services the enabled event
	// sources provide (nil = auditd only). Rules for other services are
	// excluded as never matching.
	LogsourceServices []string
	// FieldKnown reports whether the enabled event sources can emit field for
	// rules of the given logsource service. A rule that needs a field no source
	// emits can never match, so it is excluded and reported. Nil disables the
	// field check.
	FieldKnown func(service, field string) bool
	// StrictRules makes initialization fail if any rule could not be loaded,
	// or if a rule's logsource is collected but it can never match. Rules for
	// a logsource this host does not collect do not count.
	StrictRules bool
	// ServiceHint, if set, returns advice for activating rules whose logsource
	// services (sorted, deduplicated) are not collected, e.g. which flag
	// enables a source for them. It may return "".
	ServiceHint func(services []string) string
}

// New creates a new SigmaConsumer.
func New(cfg Config) *SigmaConsumer {
	throttleOn := cfg.ThrottleRate > 0
	throttleRate := rate.Limit(cfg.ThrottleRate)
	burst := cfg.ThrottleBurst
	if burst <= 0 {
		burst = 5
	}

	minLevel, minPrio, ok := normalizeSigmaLevel(cfg.MinLevel)
	if !ok {
		minLevel = normalizedLevelInfo
		minPrio = levelPriority[minLevel]
	}

	svcs := cfg.LogsourceServices
	if svcs == nil {
		svcs = defaultLogsourceServices
	}
	services := make(map[string]bool, len(svcs))
	for _, x := range svcs {
		services[strings.ToLower(x)] = true
	}

	return &SigmaConsumer{
		services:      services,
		fieldKnown:    cfg.FieldKnown,
		throttles:     make(map[string]*rate.Limiter),
		ruleLevels:    make(map[string]string),
		ruleMeta:      make(map[string]ruleMetadata),
		minLevel:      minLevel,
		minPrio:       minPrio,
		noCollapse:    cfg.NoCollapseWS,
		strictRules:   cfg.StrictRules,
		serviceHint:   cfg.ServiceHint,
		throttleOn:    throttleOn,
		throttleRate:  throttleRate,
		throttleBurst: burst,
		logger:        cfg.Logger,
	}
}

func (s *SigmaConsumer) Name() string { return "SigmaConsumer" }

// Initialize loads Sigma rules from the configured rule directories.
func (s *SigmaConsumer) Initialize() error {
	log.Info("SigmaConsumer: initialization placeholder — call InitializeWithRules to load rules")
	return nil
}

// InitializeWithRules loads rules from the given rule directories.
func (s *SigmaConsumer) InitializeWithRules(ruleDirs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ruleset, err := sigma.NewRuleset(sigma.Config{
		Directory:       ruleDirs,
		FailOnRuleParse: false,
		FailOnYamlParse: false,
		NoCollapseWS:    s.noCollapse,
	})
	if err != nil {
		log.WithError(err).Error("SigmaConsumer: failed to create sigma ruleset")
		return fmt.Errorf("creating sigma ruleset: %w", err)
	}

	var excluded []ExcludedRule
	var ruleServices, ruleCategories []string
	filteredRules := make([]*sigma.Tree, 0, len(ruleset.Rules))
	s.ruleLevels = make(map[string]string, len(ruleset.Rules))
	s.ruleMeta = make(map[string]ruleMetadata, len(ruleset.Rules))
	for _, tree := range ruleset.Rules {
		if tree == nil || tree.Rule == nil {
			continue
		}
		if !passesMinLevel(tree.Rule.Level, s.minPrio) {
			continue
		}
		if ex := s.excludeRule(tree); ex != nil {
			excluded = append(excluded, *ex)
			continue
		}

		filteredRules = append(filteredRules, tree)
		ruleServices = append(ruleServices, strings.ToLower(tree.Rule.Service))
		ruleCategories = append(ruleCategories, strings.ToLower(tree.Rule.Category))

		lookupKey := ruleLookupKey(tree.Rule.ID, tree.Rule.Title)
		s.ruleLevels[lookupKey] = tree.Rule.Level
		s.ruleMeta[lookupKey] = buildRuleMetadata(tree)
	}
	ruleset.Rules = filteredRules
	s.ruleset = ruleset
	s.ruleServices = ruleServices
	s.ruleCategories = ruleCategories
	s.prefilter = newPrefilter(filteredRules)
	s.excluded = excluded
	s.reportCoverage(ruleset, excluded)

	if neverMatch, notLoaded := strictViolations(ruleset, excluded); s.strictRules && neverMatch+notLoaded > 0 {
		return fmt.Errorf("--strict-rules: %d rule(s) can never match and %d could not be loaded (each is named in a warning above)",
			neverMatch, notLoaded)
	}

	if len(ruleDirs) > 0 && len(ruleset.Rules) == 0 {
		return fmt.Errorf(
			"no loadable Sigma rules found in %v for --min-level=%q (total=%d failed=%d unsupported=%d)",
			ruleDirs, s.minLevel, ruleset.Total, ruleset.Failed, ruleset.Unsupported,
		)
	}

	log.WithFields(log.Fields{
		"total":        ruleset.Total,
		"ok":           ruleset.Ok,
		"loaded":       len(ruleset.Rules),
		"min_level":    s.minLevel,
		"excluded":     len(excluded),
		"failed":       ruleset.Failed,
		"unsupported":  ruleset.Unsupported,
		"filtered_out": ruleset.Ok - len(ruleset.Rules),
		"prefiltered":  s.prefilter.ruleCount(),
	}).Info("Sigma rules loaded")

	return nil
}

// HandleEvent evaluates the event against all loaded Sigma rules.
func (s *SigmaConsumer) HandleEvent(event provider.Event) error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.ruleset == nil {
		return nil
	}

	for _, result := range s.evalRules(event, s.prefilter) {
		ruleID := result.ID
		if ruleID == "" {
			ruleID = result.Title
		}

		// Throttle check
		if !s.allowMatch(ruleID) {
			continue
		}

		s.matches.Add(1)
		s.emitMatch(event, result)
	}

	return nil
}

// evalRules returns the rules that match event. pf may be nil (evaluate every
// routed rule). The caller holds s.mu and has checked s.ruleset.
func (s *SigmaConsumer) evalRules(event provider.Event, pf *prefilter) []sigma.Result {
	wrapped := &sigmaEventWrapper{event: event}

	var eventServices []string
	if sp, ok := event.(ServiceProvider); ok {
		eventServices = sp.Services()
	}

	// Events of the audit/syslog families carry services and no category;
	// Sysmon-style events map from their EventID; anything else is not routed.
	category, routed := "", len(eventServices) > 0
	if !routed {
		category, routed = eventCategory(event.ID().EventID)
	}

	var lits *eventLiterals
	var results []sigma.Result
	for i, tree := range s.ruleset.Rules {
		// Category routing: a process_creation rule never sees file events,
		// audit records or syslog lines (saves most of the per-event work).
		if rc := s.ruleCategories[i]; routed && rc != "" && rc != category {
			continue
		}
		// Logsource routing: service-specific rules only see their own events.
		svc := s.ruleServices[i]
		if svc != "" && !hasService(eventServices, svc) {
			continue
		}
		// Rules with neither service nor category (keyword lists written for
		// log lines) skip auditd-style records: an exec's EXECVE record
		// repeats the command line of its process_creation event, so one
		// command would match twice.
		if svc == "" && s.ruleCategories[i] == "" && hasService(eventServices, "auditd") {
			continue
		}
		// Literal prefilter: skip a rule that needs a literal the event
		// lacks. Each field value is scanned once for all rules.
		if pf != nil && pf.rules[i] != nil {
			if lits == nil {
				lits = newEventLiterals(pf, wrapped)
			}
			if !lits.mayMatch(i) {
				continue
			}
		}
		if res, matched := tree.Eval(wrapped); matched {
			results = append(results, *res)
		}
	}
	return results
}

// allowMatch checks the per-rule rate limiter. Returns true if this match
// should be emitted.
func (s *SigmaConsumer) allowMatch(ruleID string) bool {
	if !s.throttleOn {
		return true
	}

	s.throttleMu.Lock()
	defer s.throttleMu.Unlock()

	limiter, ok := s.throttles[ruleID]
	if !ok {
		limiter = rate.NewLimiter(s.throttleRate, s.throttleBurst)
		s.throttles[ruleID] = limiter
	}

	return limiter.Allow()
}

// emitMatch logs a Sigma match.
func (s *SigmaConsumer) emitMatch(event provider.Event, result sigma.Result) {
	lookupKey := ruleLookupKey(result.ID, result.Title)
	level := alertLevelForRule(s.lookupRuleLevel(lookupKey))

	fields := log.Fields{
		logging.AlertTypeKey: logging.AlertTypeSigma,
		logging.LevelKey:     level,
		"rule_id":            result.ID,
		"rule_title":         result.Title,
		"event_id":           event.ID().EventID,
		"event_source":       event.Source(),
	}

	s.addRuleMetadataFields(fields, lookupKey)
	s.addMatchEvidenceFields(fields, lookupKey, event)

	for key, value := range AlertEventFields(event) {
		logging.AddEventField(fields, key, value)
	}

	logger := s.logger
	if logger == nil {
		logger = log.StandardLogger()
	}
	// The alert's timestamp is the time of the event, not of the log write.
	entry := log.Entry{Logger: logger, Data: fields, Time: event.Time()}
	entry.Log(level.LogLevel(), "Sigma match")
}

func sanitizeFieldForLogging(key, value string) string {
	keyLower := strings.ToLower(key)
	for _, marker := range sensitiveValueFieldNames {
		if strings.Contains(keyLower, marker) {
			return "[REDACTED]"
		}
	}

	switch key {
	// proctitle/message/raw: auditd PROCTITLE and syslog lines carry the same
	// kind of secrets as command lines; cmd: auditd USER_CMD (sudo).
	case "CommandLine", "ParentCommandLine", "proctitle", "message", "raw", "actor_cmdline", "cmd":
		value = redactSecrets(maybeHexDecode(key, value))
	}

	return value
}

// redactSecrets masks credentials in free text (command lines, log lines).
func redactSecrets(v string) string {
	v = urlCredentialPattern.ReplaceAllString(v, `$1[REDACTED]@`)
	v = authHeaderPattern.ReplaceAllString(v, `$1[REDACTED]`)
	v = userPassFlagPattern.ReplaceAllStringFunc(v, func(m string) string {
		if dateFormatPattern.MatchString(m) {
			return m
		}
		return userPassFlagPattern.ReplaceAllString(m, `$1$2[REDACTED]`)
	})
	v = attachedPasswordPattern.ReplaceAllString(v, `$1[REDACTED]`)
	v = toolPasswordPattern.ReplaceAllString(v, `$1[REDACTED]`)
	v = replaceSecretValue(sshpassPattern, v)
	if loc := curlPattern.FindStringIndex(v); loc != nil {
		v = v[:loc[1]] + curlSecretFlagPattern.ReplaceAllString(v[loc[1]:], `$1[REDACTED]`)
	}
	v = replaceSecretValue(envSecretPattern, v)
	v = replaceSecretValue(cmdlineFlagSecretPattern, v)
	v = replaceSecretValue(cmdlineInlineSecretPattern, v)
	return v
}

// replaceSecretValue masks the last capture group (the value) of each match
// of re, unless the value is code: redaction must not hide an attacker's
// payload behind a credential-looking name (x_password='curl evil|sh').
func replaceSecretValue(re *regexp.Regexp, v string) string {
	idx := re.FindAllStringSubmatchIndex(v, -1)
	if idx == nil {
		return v
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		vs, ve := m[len(m)-2], m[len(m)-1]
		if vs < 0 || codeLikeValue.MatchString(v[vs:ve]) {
			continue
		}
		b.WriteString(v[last:vs])
		b.WriteString("[REDACTED]")
		last = ve
	}
	b.WriteString(v[last:])
	return b.String()
}

// maybeHexDecode decodes auditd's hex encoding of the USER_CMD cmd field so
// the secret patterns can see it.
func maybeHexDecode(key, v string) string {
	if key != "cmd" || len(v) < 2 || len(v)%2 != 0 {
		return v
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return v
	}
	return string(b)
}

var (
	// a<N> and auditd's split long arguments a<N>[<i>]
	argIndexPattern       = regexp.MustCompile(`^a([0-9]+)(?:\[[0-9]+\])?$`)
	secretFlagOnlyPattern = regexp.MustCompile(`(?i)^--?(?:` + secretWord + `)$`)
	// options whose *next* argument is a credential for well-known tools
	nextArgSecretFlags = map[string]map[string]bool{
		"redis-cli": {"-a": true},
		"curl": {
			"-u": true, "--user": true, "--proxy-user": true,
			"-b": true, "--cookie": true, "--oauth2-bearer": true,
		},
		"wget":      {"--password": true, "--http-password": true, "--ftp-password": true},
		"smbclient": {"-U": true},
	}
)

// redactArgv masks auditd EXECVE arguments (a0..aN) that follow a secret flag
// ("--password" "hunter2") or carry an inline secret ("--token=abc").
func redactArgv(f map[string]string) {
	tool := strings.ToLower(f["a0"])
	if i := strings.LastIndexByte(tool, '/'); i >= 0 {
		tool = tool[i+1:]
	}
	var sshpassArg, sshpassMasked string
	if tool == "sshpass" {
		sshpassArg, sshpassMasked = sshpassPassword(f)
	}
	for k, v := range f {
		m := argIndexPattern.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		if k == sshpassArg {
			f[k] = sshpassMasked
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			prev := f["a"+strconv.Itoa(n-1)]
			if secretFlagOnlyPattern.MatchString(prev) || nextArgSecretFlags[tool][prev] {
				f[k] = "[REDACTED]"
				continue
			}
			// mysql -pSECRET
			if (strings.HasPrefix(tool, "mysql") || strings.HasPrefix(tool, "mariadb")) &&
				strings.HasPrefix(v, "-p") && len(v) > 2 {
				f[k] = "-p[REDACTED]"
				continue
			}
			// curl -bname=SECRET, --cookie=name=SECRET
			if tool == "curl" {
				if m := curlSecretFlagPattern.FindStringSubmatch(" " + v); m != nil && strings.HasPrefix(v, "-") {
					f[k] = strings.TrimSpace(m[1]) + "[REDACTED]"
					continue
				}
			}
		}
		f[k] = redactSecrets(v)
	}
}

// sshpassPassword returns the argument of an sshpass call that holds the
// password, and that argument with the password masked. Like sshpass, it stops
// at the command to run, whose own -p is something else. Empty if there is none.
func sshpassPassword(f map[string]string) (arg, masked string) {
	for n := 1; ; n++ {
		arg = "a" + strconv.Itoa(n)
		v := f[arg]
		if len(v) < 2 || v[0] != '-' {
			return "", ""
		}
		opt := strings.IndexAny(v, "pPfd") // the options that take a value
		if opt < 0 {
			continue
		}
		attached := opt+1 < len(v)
		switch {
		case v[opt] == 'p' && attached:
			return arg, v[:opt+1] + "[REDACTED]"
		case v[opt] == 'p':
			arg = "a" + strconv.Itoa(n+1)
			if _, ok := f[arg]; !ok {
				return "", ""
			}
			return arg, "[REDACTED]"
		case !attached:
			n++ // the next argument is the option's value
		}
	}
}

// AlertEventFields returns the fields of an event as alerts show them: with
// those the event has for alerts only (provider.AlertFielder), and secrets
// masked.
func AlertEventFields(event provider.Event) map[string]string {
	raw := make(map[string]string, 24)
	event.ForEach(func(key, value string) { raw[key] = value })
	if af, ok := event.(provider.AlertFielder); ok {
		for key, value := range af.AlertFields() {
			if _, taken := raw[key]; !taken {
				raw[key] = value
			}
		}
	}
	return RedactFields(raw)
}

// RedactFields returns a copy of an event's fields with secrets masked (the
// same redaction applied to Sigma match output). Used for trace logging.
func RedactFields(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	redactArgv(out)
	for k, v := range out {
		out[k] = sanitizeFieldForLogging(k, v)
	}
	return out
}

// SanitizeCmdline redacts secrets in a command line (exported for other
// components that log command lines, e.g. tamper alerts).
func SanitizeCmdline(v string) string { return sanitizeFieldForLogging("CommandLine", v) }

// lookupRuleLevel finds the level string for a rule by its ID.
func (s *SigmaConsumer) lookupRuleLevel(ruleID string) string {
	if s.ruleLevels == nil {
		return ""
	}
	return s.ruleLevels[ruleID]
}

// alertLevelForRule is the alert level for a rule's level. A rule without a
// valid level (only loaded at --min-level info) alerts as medium.
func alertLevelForRule(ruleLevel string) logging.AlertLevel {
	if l, ok := logging.ParseAlertLevel(ruleLevel); ok {
		return l
	}
	return logging.LevelMedium
}

// Matches returns the number of Sigma matches detected.
func (s *SigmaConsumer) Matches() uint64 {
	return s.matches.Load()
}

// Close cleans up the consumer.
func (s *SigmaConsumer) Close() error {
	return nil
}

// sigmaEventWrapper adapts a provider.Event to the go-sigma-rule-engine Event
// interface (Keyworder + Selector).
type sigmaEventWrapper struct {
	event provider.Event

	// Keywords() is called by every keyword rule; build the slice once.
	kw     []string
	kwDone bool
}

// Select implements sigma.Selector — performs key-value lookup for structured data.
func (w *sigmaEventWrapper) Select(key string) (interface{}, bool) {
	// EventID lives on the event identifier, not in the data fields.
	if key == "EventID" {
		return int(w.event.ID().EventID), true
	}
	v := w.event.Value(key)
	if !v.Valid {
		return nil, false
	}
	return v.String, true
}

// Keywords implements sigma.Keyworder — returns unstructured message fields.
// KeywordProvider is implemented by events whose keyword-searchable text is
// narrower than all field values (syslog lines: the message only; eBPF
// events: a process's command line, a created file's name, an auditd-style
// record's own fields).
type KeywordProvider interface {
	KeywordValues() []string
}

func (w *sigmaEventWrapper) Keywords() ([]string, bool) {
	if !w.kwDone {
		if kp, ok := w.event.(KeywordProvider); ok {
			w.kw = kp.KeywordValues()
		} else {
			w.event.ForEach(func(_, value string) { w.kw = append(w.kw, value) })
		}
		w.kwDone = true
	}
	return w.kw, len(w.kw) > 0
}

// sigmaEventWrapperForReplay adapts a DataFieldsMap to go-sigma-rule-engine Event.
type sigmaEventWrapperForReplay struct {
	fields map[string]string
}

// Select implements sigma.Selector.
func (w *sigmaEventWrapperForReplay) Select(key string) (interface{}, bool) {
	v, ok := w.fields[key]
	return v, ok
}

// Keywords implements sigma.Keyworder.
func (w *sigmaEventWrapperForReplay) Keywords() ([]string, bool) {
	var keywords []string
	for _, v := range w.fields {
		keywords = append(keywords, v)
	}
	if len(keywords) == 0 {
		return nil, false
	}
	return keywords, true
}

// EvalFieldsMap evaluates a map of field values against all rules. Used by
// the replay provider for testing.
func (s *SigmaConsumer) EvalFieldsMap(fields map[string]string) []sigma.Result {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.ruleset == nil {
		return nil
	}

	wrapped := &sigmaEventWrapperForReplay{fields: fields}
	results, match := s.ruleset.EvalAll(wrapped)
	if !match {
		return nil
	}
	return results
}

// FormatMatchMessage creates a human-readable match description.
func FormatMatchMessage(event provider.Event, result sigma.Result, level string) string {
	image := event.Value("Image").String
	cmdline := event.Value("CommandLine").String
	pid := event.Value("ProcessId").String

	return fmt.Sprintf(
		"[%s] %s | PID=%s Image=%s CommandLine=%s",
		level, result.ID, pid, image, cmdline,
	)
}

func hasService(list []string, svc string) bool {
	for _, x := range list {
		if strings.EqualFold(x, svc) {
			return true
		}
	}
	return false
}

// eventCategory maps the Sysmon-style EventIDs of the eBPF provider to Sigma
// logsource categories. Other events (audit records, syslog lines) have none.
func eventCategory(id uint16) (category string, routed bool) {
	switch id {
	case 1:
		return "process_creation", true
	case 3:
		return "network_connection", true
	case 11:
		return "file_event", true
	case 100: // bpf_event: no Sigma category, but never process/file/network
		return "", true
	}
	return "", false
}
