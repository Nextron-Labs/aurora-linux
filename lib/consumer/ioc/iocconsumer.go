package ioc

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	log "github.com/sirupsen/logrus"
)

var (
	sensitiveValueFieldNames = []string{
		"password", "passwd", "secret", "token", "api_key", "apikey",
	}
	cmdlineInlineSecretPattern = regexp.MustCompile(`(?i)(password|passwd|pwd|token|secret|api[_-]?key)(\s*[:=]\s*)([^\s"'` + "`" + `]+)`)
	cmdlineFlagSecretPattern   = regexp.MustCompile(`(?i)(--?(?:password|passwd|pwd|token|secret|api[_-]?key))(?:\s+|=)([^\s"'` + "`" + `]+)`)
)

var (
	filenameIOCMatchFields = []string{"Image", "ParentImage", "TargetFilename", "CommandLine", "ParentCommandLine"}
	c2IOCMatchFields       = []string{"DestinationIp", "DestinationHostname"}
)

// Config holds IOC consumer configuration.
type Config struct {
	FilenameIOCPath string
	C2IOCPath       string

	FilenameIOCRequired bool
	C2IOCRequired       bool

	Logger *log.Logger
}

// Consumer matches events against IOC lists.
type Consumer struct {
	cfg Config

	filenameEntries []filenameIOCEntry
	filenameIdx     *filenameIndex
	idxOnce         sync.Once
	c2Domains       map[string]c2IOCEntry
	c2IPs           map[string]c2IOCEntry
	skippedLines    int

	logger *log.Logger

	matches atomic.Uint64
}

// New creates a new IOC consumer.
func New(cfg Config) *Consumer {
	return &Consumer{cfg: cfg, logger: cfg.Logger}
}

// Name returns the consumer name.
func (c *Consumer) Name() string { return "IOCConsumer" }

// Initialize loads IOC files.
func (c *Consumer) Initialize() error {
	filenamePath, c2Path, filenameRequired, c2Required := resolveIOCPaths(c.cfg.FilenameIOCPath, c.cfg.C2IOCPath)
	c.cfg.FilenameIOCPath = filenamePath
	c.cfg.C2IOCPath = c2Path

	filenameEntries, filenameSkipped, err := loadFilenameIOCs(c.cfg.FilenameIOCPath, filenameRequired || c.cfg.FilenameIOCRequired)
	if err != nil {
		return err
	}
	c2Domains, c2IPs, c2Skipped, err := loadC2IOCs(c.cfg.C2IOCPath, c2Required || c.cfg.C2IOCRequired)
	if err != nil {
		return err
	}
	c.skippedLines = filenameSkipped + c2Skipped

	c.filenameEntries = filenameEntries
	c.idxOnce.Do(func() { c.filenameIdx = newFilenameIndex(c.filenameEntries) })
	c.c2Domains = c2Domains
	c.c2IPs = c2IPs

	log.WithFields(log.Fields{
		"filename_iocs": len(c.filenameEntries),
		"c2_domains":    len(c.c2Domains),
		"c2_ips":        len(c.c2IPs),
		"skipped_lines": c.skippedLines,
		"filename_path": strings.TrimSpace(c.cfg.FilenameIOCPath),
		"c2_path":       strings.TrimSpace(c.cfg.C2IOCPath),
	}).Info("IOC sets loaded")

	return nil
}

// HandleEvent evaluates an event against loaded IOC entries.
func (c *Consumer) HandleEvent(event provider.Event) error {
	// Built once on first use (cheap atomic check afterwards); entries are
	// immutable after Initialize.
	c.idxOnce.Do(func() { c.filenameIdx = newFilenameIndex(c.filenameEntries) })
	var candBuf [32]int
	for _, key := range filenameIOCMatchFields {
		value := strings.TrimSpace(event.Value(key).String)
		if value == "" {
			continue
		}
		cands, all := candBuf[:0], true
		if c.filenameIdx != nil {
			cands, all = c.filenameIdx.candidates(value, cands)
		}
		n := len(cands)
		if all {
			n = len(c.filenameEntries)
		}
		for k := 0; k < n; k++ {
			i := k
			if !all {
				i = cands[k]
			}
			entry := c.filenameEntries[i]
			if !entry.pattern.MatchString(value) {
				continue
			}
			if entry.falsePositive != nil && entry.falsePositive.MatchString(value) {
				continue
			}
			c.matches.Add(1)
			c.emitFilenameMatch(event, key, value, entry)
		}
	}

	for _, key := range c2IOCMatchFields {
		value := strings.TrimSpace(event.Value(key).String)
		if value == "" {
			continue
		}

		switch key {
		case "DestinationIp":
			if ip := normalizeIP(value); ip != "" {
				if entry, ok := c.c2IPs[ip]; ok {
					c.matches.Add(1)
					c.emitC2Match(event, key, value, entry)
				}
			}
		case "DestinationHostname":
			host := normalizeDomain(value)
			if host == "" {
				continue
			}
			if entry, ok := c.c2Domains[host]; ok {
				c.matches.Add(1)
				c.emitC2Match(event, key, value, entry)
			}
		}
	}

	return nil
}

func (c *Consumer) emitFilenameMatch(event provider.Event, field, value string, entry filenameIOCEntry) {
	level, levelName := scoreToLevel(entry.score)

	fields := log.Fields{
		"ioc_type":       "filename",
		"ioc_field":      field,
		"ioc_value":      sanitizeFieldForLogging(field, value),
		"ioc_regex":      entry.rawPattern,
		"ioc_score":      entry.score,
		"ioc_level":      levelName,
		"ioc_line":       entry.line,
		"ioc_source":     filepath.Base(strings.TrimSpace(c.cfg.FilenameIOCPath)),
		"event_provider": event.ID().ProviderName,
		"event_id":       event.ID().EventID,
		"event_source":   event.Source(),
		"event_process":  event.Process(),
		"event_time":     event.Time().UTC().Format(time.RFC3339Nano),
	}
	if entry.rawFalsePositive != "" {
		fields["ioc_false_positive_regex"] = entry.rawFalsePositive
	}
	addEventFields(fields, event)

	entryLog := log.Entry{Logger: effectiveLogger(c.logger), Data: fields}
	entryLog.Log(level, "IOC match")
}

func (c *Consumer) emitC2Match(event provider.Event, field, value string, entry c2IOCEntry) {
	level, levelName := scoreToLevel(entry.score)

	fields := log.Fields{
		"ioc_type":       "c2",
		"ioc_field":      field,
		"ioc_value":      sanitizeFieldForLogging(field, value),
		"ioc_indicator":  entry.indicator,
		"ioc_score":      entry.score,
		"ioc_level":      levelName,
		"ioc_source":     filepath.Base(strings.TrimSpace(c.cfg.C2IOCPath)),
		"event_provider": event.ID().ProviderName,
		"event_id":       event.ID().EventID,
		"event_source":   event.Source(),
		"event_process":  event.Process(),
		"event_time":     event.Time().UTC().Format(time.RFC3339Nano),
	}
	addEventFields(fields, event)

	entryLog := log.Entry{Logger: effectiveLogger(c.logger), Data: fields}
	entryLog.Log(level, "IOC match")
}

func addEventFields(fields log.Fields, event provider.Event) {
	event.ForEach(func(key, value string) {
		safeValue := sanitizeFieldForLogging(key, value)
		if _, exists := fields[key]; exists {
			key = "event_" + key
			if _, exists := fields[key]; exists {
				return
			}
		}
		fields[key] = safeValue
	})
}

func effectiveLogger(logger *log.Logger) *log.Logger {
	if logger != nil {
		return logger
	}
	return log.StandardLogger()
}

// scoreToLevel maps a numeric IOC score (0–100) to a log level and a
// human-readable level name aligned with the Sigma severity scale.
//
// The mapping mirrors how Sigma rule levels translate to log output:
//
//	Score 0–39   → info       → log.InfoLevel
//	Score 40–59  → low        → log.InfoLevel
//	Score 60–74  → medium     → log.WarnLevel
//	Score 75–89  → high       → log.ErrorLevel
//	Score 90–100 → critical   → log.ErrorLevel
//
// This keeps IOC-based alerts consistent with Sigma-based alerts so
// that downstream consumers (SIEM, dashboards) can filter uniformly.
func scoreToLevel(score int) (log.Level, string) {
	switch {
	case score >= 90:
		return log.ErrorLevel, "critical"
	case score >= 75:
		return log.ErrorLevel, "high"
	case score >= 60:
		return log.WarnLevel, "medium"
	case score >= 40:
		return log.InfoLevel, "low"
	default:
		return log.InfoLevel, "info"
	}
}

// logLevelForFilenameScore is kept for backwards compatibility in tests
// that reference the old function name. New code should use scoreToLevel.
func logLevelForFilenameScore(score int) log.Level {
	level, _ := scoreToLevel(score)
	return level
}

func sanitizeFieldForLogging(key, value string) string {
	keyLower := strings.ToLower(key)
	for _, marker := range sensitiveValueFieldNames {
		if strings.Contains(keyLower, marker) {
			return "[REDACTED]"
		}
	}

	switch key {
	case "CommandLine", "ParentCommandLine":
		value = cmdlineInlineSecretPattern.ReplaceAllString(value, `$1$2[REDACTED]`)
		value = cmdlineFlagSecretPattern.ReplaceAllString(value, `$1 [REDACTED]`)
	}

	return value
}

// Matches returns the number of IOC matches emitted.
func (c *Consumer) Matches() uint64 {
	return c.matches.Load()
}

// SkippedLines returns how many IOC lines were skipped as invalid. Each is
// named in a startup warning.
func (c *Consumer) SkippedLines() int { return c.skippedLines }

// Close closes consumer resources.
func (c *Consumer) Close() error { return nil }

func normalizeDomain(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(value, ".")
	return value
}

func normalizeIP(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.String()
	}
	return ""
}

func defaultIOCPaths() (filenamePath, c2Path string) {
	exe, err := os.Executable()
	if err != nil {
		return "", ""
	}
	dir := filepath.Dir(exe)
	return filepath.Join(dir, "resources", "iocs", "filename-iocs.txt"), filepath.Join(dir, "resources", "iocs", "c2-iocs.txt")
}

func resolveIOCPaths(filenamePath, c2Path string) (resolvedFilename, resolvedC2 string, filenameRequired, c2Required bool) {
	resolvedFilename = strings.TrimSpace(filenamePath)
	resolvedC2 = strings.TrimSpace(c2Path)
	filenameRequired = resolvedFilename != ""
	c2Required = resolvedC2 != ""

	if resolvedFilename != "" && resolvedC2 != "" {
		return resolvedFilename, resolvedC2, filenameRequired, c2Required
	}

	defaultFilename, defaultC2 := defaultIOCPaths()
	if resolvedFilename == "" {
		resolvedFilename = defaultFilename
	}
	if resolvedC2 == "" {
		resolvedC2 = defaultC2
	}

	return resolvedFilename, resolvedC2, filenameRequired, c2Required
}

func missingIOCSourceError(kind, path string, err error) error {
	return fmt.Errorf("opening %s IOC file %q: %w", kind, path, err)
}
