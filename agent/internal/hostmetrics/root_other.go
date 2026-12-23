//go:build !linux

package hostmetrics

func filesystemUsage(*Snapshot) {}
