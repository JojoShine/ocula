//go:build !unix

package hostmetrics

func NewSecurity(LogBuffer) func() map[string]int { return nil }

func NewServiceLogs(bool, bool, LogBuffer) func() *ServiceLogs { return nil }

func ReadEvidence(string, bool, bool, bool) []struct{} { return nil }
