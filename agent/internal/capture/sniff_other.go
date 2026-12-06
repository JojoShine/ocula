//go:build !linux

package capture

import (
	"context"
	"errors"
)

// ErrSniffUnsupportedPlatform is returned when --mode sniff is launched on non-Linux hosts.
var ErrSniffUnsupportedPlatform = errors.New("宿主机 AF_PACKET 零侵入抓包（sniff 模式）仅支持 Linux 服务器（部署到目标 Linux 宿主机即可零改 Nginx 运行）；本机 macOS 请使用 proxy / mirror / replay 模式。")

// DiscoverLocalHTTPPorts is only supported on Linux hosts with /proc/net/tcp.
func DiscoverLocalHTTPPorts() ([]uint16, error) {
	return nil, ErrSniffUnsupportedPlatform
}

// RunSniff returns a friendly error message on non-Linux platforms.
func RunSniff(_ context.Context, _ SniffConfig, _ EventSink) error {
	return ErrSniffUnsupportedPlatform
}
