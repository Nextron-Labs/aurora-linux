package logging

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"os"
	"strings"

	log "github.com/sirupsen/logrus"
)

// Fields every alert carries, whatever raised it. AlertTypeKey is set by the
// component that raises the alert, the others by AlertContext.
const (
	AlertTypeKey     = "alert_type"
	AlertIDKey       = "alert_id"
	AgentRunIDKey    = "agent_run_id"
	AgentHostnameKey = "agent_hostname"
	AgentVersionKey  = "agent_version"
)

// Values of AlertTypeKey.
const (
	AlertTypeSigma  = "sigma"
	AlertTypeIOC    = "ioc"
	AlertTypeTamper = "tamper"
)

// AlertContext is a logrus hook that gives every alert an ID and says which
// Aurora process on which host raised it. Add it to the alert logger before
// the hooks that write to a file or the network: logrus runs hooks in order on
// one copy of the entry, so all outputs then write the same alert_id.
type AlertContext struct {
	RunID   string
	Version string
}

// NewAlertContext returns the context of this Aurora process, with a new
// random run ID.
func NewAlertContext(version string) *AlertContext {
	return &AlertContext{RunID: newRunID(), Version: strings.TrimPrefix(strings.TrimSpace(version), "v")}
}

// Levels implements log.Hook.
func (c *AlertContext) Levels() []log.Level { return log.AllLevels }

// Fire implements log.Hook. Entries without an AlertLevel are not alerts.
func (c *AlertContext) Fire(entry *log.Entry) error {
	if _, ok := alertLevel(entry); !ok {
		return nil
	}
	entry.Data[AlertIDKey] = newUUID()
	entry.Data[AgentRunIDKey] = c.RunID
	entry.Data[AgentHostnameKey] = localHostname()
	entry.Data[AgentVersionKey] = c.Version
	return nil
}

// localHostname is the host's current name, or "-" if it has none.
func localHostname() string {
	h, err := os.Hostname()
	if h = strings.TrimSpace(h); err != nil || h == "" {
		return "-"
	}
	return h
}

// newUUID returns a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var runIDEncoding = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

// newRunID returns "R-" and 12 random characters.
func newRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "R-" + runIDEncoding.EncodeToString(b[:])[:12]
}
