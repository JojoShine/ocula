//go:build !linux

package hostmetrics

import "context"

func NewLanding(context.Context, string) func() *LandingSnapshot { return nil }

func NewIntel(context.Context) func() *IntelSnapshot { return nil }
