package thorv3

import (
	"strings"

	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
)

// Score thresholds that turn a score into meta.level. They follow THOR's
// default --alert, --warning and --notice values and are the lower bounds that
// Aurora's IOC scores already use for "high", "medium" and "low".
const (
	AlertScore   = 75
	WarningScore = 60
	NoticeScore  = 40
)

// ScoreForSigmaLevel returns the score for a Sigma rule level. Sigma has no
// score, so each level gets the lowest score Aurora's IOC levels map to it:
// critical 90, high 75, medium 60, low 40, informational 20.
func ScoreForSigmaLevel(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical":
		return 90
	case "high":
		return AlertScore
	case "medium":
		return WarningScore
	case "low":
		return NoticeScore
	default: // informational, or no level
		return 20
	}
}

// LevelForScore returns the THOR log level of an assessment with this score.
func LevelForScore(score int) thorlog.LogLevel {
	switch {
	case score >= AlertScore:
		return thorlog.Alert
	case score >= WarningScore:
		return thorlog.Warning
	case score >= NoticeScore:
		return thorlog.Notice
	default:
		return thorlog.Info
	}
}
