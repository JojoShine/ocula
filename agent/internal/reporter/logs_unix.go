//go:build !windows

package reporter

import "ocula/agent/internal/logsource"

var inspectLogs = logsource.Inspect
