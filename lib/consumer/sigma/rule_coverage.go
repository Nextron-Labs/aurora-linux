package sigma

import (
	"fmt"
	"sort"
	"strings"

	sigma "github.com/Nextron-Labs/aurora-linux/third_party/go-sigma-rule-engine"
	log "github.com/sirupsen/logrus"
)

// defaultLogsourceServices is used when Config.LogsourceServices is nil.
var defaultLogsourceServices = []string{"auditd"}

// ServiceProvider is implemented by events that belong to Sigma logsource
// services (e.g. "auditd", "syslog", "sshd"). Rules that name a service are
// only evaluated against events that list it; rules without a service see
// every event.
type ServiceProvider interface {
	Services() []string
}

// ExcludedRule is a rule that loaded but can never match on this host.
type ExcludedRule struct {
	Path, ID, Title, Reason string
	// Service is the logsource service that is not collected, when that is
	// the reason. Such a rule is not applicable rather than broken: enabling
	// a source for the service activates it.
	Service string
	// NotApplicable is set when the rule's logsource (product or service) is
	// not collected on this host. It is unset when the logsource is collected
	// but the rule needs a field no enabled source emits.
	NotApplicable bool
}

// excludeRule returns why tree can never match, or nil if it can.
func (s *SigmaConsumer) excludeRule(tree *sigma.Tree) *ExcludedRule {
	ex := &ExcludedRule{Path: tree.Rule.Path, ID: tree.Rule.ID, Title: tree.Rule.Title}
	ls := tree.Rule.Logsource
	if p := strings.ToLower(ls.Product); p != "" && p != "linux" {
		ex.Reason = fmt.Sprintf("logsource product %q is not collected (Aurora is Linux-only)", ls.Product)
		ex.NotApplicable = true
		return ex
	}
	service := strings.ToLower(ls.Service)
	if service != "" && !s.services[service] {
		ex.Reason = fmt.Sprintf("logsource service %q is not collected", ls.Service)
		ex.Service = service
		ex.NotApplicable = true
		return ex
	}
	if s.fieldKnown == nil {
		return nil
	}
	known := func(f string) bool { return s.fieldKnown(service, f) }
	if tree.CanMatch(known) {
		return nil
	}
	ex.Reason = fmt.Sprintf("requires field(s) never emitted by the enabled event sources: %s",
		strings.Join(tree.MissingFields(known), ", "))
	return ex
}

// strictViolations counts the rules --strict-rules fails on: rules that could
// not be loaded and rules whose logsource is collected but that can never
// match. Rules for a logsource this host does not collect are not counted.
func strictViolations(rs *sigma.Ruleset, excluded []ExcludedRule) (neverMatch, notLoaded int) {
	for _, ex := range excluded {
		if !ex.NotApplicable {
			neverMatch++
		}
	}
	return neverMatch, rs.Failed + rs.Unsupported
}

// FailedRules returns how many rules could not be loaded, including rules
// that use an unsupported construct. Each is named in a startup warning.
func (s *SigmaConsumer) FailedRules() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ruleset == nil {
		return 0
	}
	return s.ruleset.Failed + s.ruleset.Unsupported
}

// Excluded returns the rules removed because they can never match.
func (s *SigmaConsumer) Excluded() []ExcludedRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]ExcludedRule(nil), s.excluded...)
}

func (s *SigmaConsumer) reportCoverage(rs *sigma.Ruleset, excluded []ExcludedRule) {
	for _, sk := range rs.Skipped {
		fields := log.Fields{"rule_path": sk.Path, "reason": sk.Reason}
		if sk.ID != "" {
			fields["sigma_rule"] = sk.ID
		}
		if sk.Title != "" {
			fields["sigma_title"] = sk.Title
		}
		if sk.Unsupported {
			log.WithFields(fields).Warn("Sigma rule skipped: it uses an unsupported construct")
		} else {
			log.WithFields(fields).Warn("Sigma rule skipped: it could not be loaded")
		}
	}
	var services []string
	seen := map[string]bool{}
	notApplicable := 0
	for _, ex := range excluded {
		fields := log.Fields{
			"rule_path": ex.Path, "sigma_rule": ex.ID, "sigma_title": ex.Title, "reason": ex.Reason,
		}
		if ex.NotApplicable {
			// Expected on most hosts: list them only with --verbose.
			notApplicable++
			log.WithFields(fields).Debug("Sigma rule not active: its logsource is not collected on this host")
			if ex.Service != "" && !seen[ex.Service] {
				seen[ex.Service] = true
				services = append(services, ex.Service)
			}
			continue
		}
		log.WithFields(fields).Warn("Sigma rule excluded: it can never match on this host")
	}
	if notApplicable > 0 {
		sort.Strings(services)
		entry := log.WithField("rules", notApplicable)
		if len(services) > 0 {
			entry = entry.WithField("services", strings.Join(services, ","))
		}
		msg := "Some Sigma rules are not active because their logsource is not collected on this host (--verbose lists them)"
		if s.serviceHint != nil {
			if hint := s.serviceHint(services); hint != "" {
				msg += "; " + hint
			}
		}
		entry.Info(msg)
	}
	neverMatch, notLoaded := strictViolations(rs, excluded)
	if neverMatch+notLoaded > 0 {
		log.WithFields(log.Fields{
			"excluded_never_match": neverMatch,
			"failed":               rs.Failed,
			"unsupported":          rs.Unsupported,
		}).Warn("Some Sigma rules are not active")
	}
}
