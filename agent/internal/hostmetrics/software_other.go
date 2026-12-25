//go:build !linux

package hostmetrics

import "context"

func collectSoftwareAudit(_ context.Context) *SoftwareAudit {
	return nil
}
