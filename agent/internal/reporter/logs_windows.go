package reporter

import "ocula/agent/internal/protocol"

// The Windows service handles IIS probes in its own heartbeat.
func inspectLogs(protocol.LogSourceProbe) *protocol.LogSourceResult { return nil }
