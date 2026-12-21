//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const ethPAll = 0x0003

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

// DiscoverLocalHTTPPorts inspects /proc/net/tcp and /proc/net/tcp6 for LISTEN (0A)
// sockets and returns sorted candidate HTTP business ports (excluding common
// non-HTTP infrastructure ports).
func DiscoverLocalHTTPPorts() ([]uint16, error) {
	seen := make(map[uint16]struct{})
	var readAny bool
	var lastErr error

	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			lastErr = err
			continue
		}
		readAny = true
		for _, p := range ParseProcNetTCP(string(raw)) {
			seen[p] = struct{}{}
		}
	}
	if !readAny && lastErr != nil {
		return nil, fmt.Errorf("read /proc/net/tcp*: %w", lastErr)
	}

	ports := make([]uint16, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports, nil
}

// RunSniff opens native Linux AF_PACKET raw sockets (zero CGO, zero libpcap),
// passively captures plaintext HTTP traffic on the configured interface(s), and
// emits sanitized events to sink until ctx is cancelled.
func RunSniff(ctx context.Context, cfg SniffConfig, sink EventSink) error {
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stdout, "", log.LstdFlags)
	}

	autoPorts, ports, err := ParsePortsFlag(cfg.Ports)
	if err != nil {
		return err
	}
	if autoPorts && cfg.BindPorts == nil {
		discovered, err := DiscoverLocalHTTPPorts()
		if err != nil {
			logger.Printf("[ocula-agent] port auto-discovery warning: %v", err)
		} else {
			ports = discovered
		}
		logger.Printf("[ocula-agent] sniff auto-discovered HTTP ports: %v", ports)
	}

	maxBuf := cfg.MaxInspectBytes
	if maxBuf <= 0 {
		maxBuf = DefaultMaxStreamBufBytes
	}
	reassembler := NewHTTPStreamReassembler(StreamConfig{
		Ports:               ports,
		OculaBasePath:       cfg.OculaBasePath,
		MaxBufBytes:         maxBuf,
		MaxFlows:            DefaultMaxTrackedFlows,
		IdleTimeout:         DefaultFlowIdleTimeout,
		CleanupInterval:     DefaultCleanupInterval,
		Salt:                cfg.Salt,
		IncludeEphemeralRaw: cfg.IncludeEphemeralRaw,
		Reporting:           cfg.Reporting,
		RiskBusinessFields:  cfg.RiskBusinessFields,
		RiskHTTPPackets:     cfg.RiskHTTPPackets,
		RawEvidenceHost:     cfg.RawEvidenceHost,
		PassiveHTTPHost:     cfg.PassiveHTTPHost,
		PassiveHTTPPaths:    cfg.PassiveHTTPPaths,
	}, sink)

	if cfg.BindPorts != nil {
		cfg.BindPorts(reassembler)
	}

	fds, boundNames, err := openSniffSockets(cfg.Iface)
	if err != nil {
		return err
	}

	reassembler.StartCleanup(ctx)
	defer reassembler.Stop()

	if cfg.OnReady != nil {
		cfg.OnReady()
	}

	logger.Printf("[ocula-agent] AF_PACKET sniff active | ifaces=%s ports=%v",
		strings.Join(boundNames, ","), ports)

	var wg sync.WaitGroup

	// Hot-refresh auto-discovered ports every 60 seconds.
	if autoPorts && cfg.BindPorts == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			lastSig := formatPortList(ports)
			for {
				select {
				case <-ticker.C:
					next, err := DiscoverLocalHTTPPorts()
					if err != nil {
						continue
					}
					sig := formatPortList(next)
					if sig != lastSig {
						lastSig = sig
						reassembler.SetPorts(next)
						logger.Printf("[ocula-agent] sniff refreshed HTTP ports: %v", next)
					}
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Close all sockets promptly on context cancellation.
	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			for _, fd := range fds {
				_ = syscall.Close(fd)
			}
		})
	}
	go func() {
		<-ctx.Done()
		closeAll()
	}()

	for i, fd := range fds {
		wg.Add(1)
		go func(sockFD int, name string) {
			defer wg.Done()
			// 65536+64 bytes handles Linux loopback MTU (65536) without truncation.
			buf := make([]byte, 65600)
			for {
				if ctx.Err() != nil {
					return
				}
				n, _, err := syscall.Recvfrom(sockFD, buf, 0)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
						continue
					}
					if errors.Is(err, syscall.EBADF) {
						return
					}
					logger.Printf("[ocula-agent] sniff recv error on %s: %v", name, err)
					time.Sleep(100 * time.Millisecond)
					continue
				}
				if n > 0 {
					if cfg.Flows != nil {
						cfg.Flows.Observe(buf[:n])
					}
					reassembler.ProcessPacket(buf[:n])
				}
			}
		}(fd, boundNames[i])
	}

	wg.Wait()
	closeAll()
	return nil
}

func openSniffSockets(ifaceSpec string) ([]int, []string, error) {
	spec := strings.TrimSpace(ifaceSpec)
	if spec == "" {
		spec = "lo"
	}
	var names []string
	bindAll := false
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.EqualFold(tok, "all") || strings.EqualFold(tok, "any") {
			bindAll = true
			break
		}
		names = append(names, tok)
	}
	if !bindAll && len(names) == 0 {
		names = []string{"lo"}
	}

	proto := htons(ethPAll)
	openOne := func(ifindex int) (int, error) {
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
		if err != nil {
			return -1, fmt.Errorf("AF_PACKET socket failed (requires root or CAP_NET_RAW): %w", err)
		}
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{
			Sec:  0,
			Usec: 500000,
		})
		if ifindex > 0 {
			sa := &syscall.SockaddrLinklayer{
				Protocol: proto,
				Ifindex:  ifindex,
			}
			if err := syscall.Bind(fd, sa); err != nil {
				_ = syscall.Close(fd)
				return -1, fmt.Errorf("bind AF_PACKET ifindex=%d: %w", ifindex, err)
			}
		}
		return fd, nil
	}

	if bindAll {
		fd, err := openOne(0)
		if err != nil {
			return nil, nil, err
		}
		return []int{fd}, []string{"all"}, nil
	}

	fds := make([]int, 0, len(names))
	bound := make([]string, 0, len(names))
	for _, name := range names {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			for _, f := range fds {
				_ = syscall.Close(f)
			}
			return nil, nil, fmt.Errorf("lookup interface %q: %w", name, err)
		}
		fd, err := openOne(ifi.Index)
		if err != nil {
			for _, f := range fds {
				_ = syscall.Close(f)
			}
			return nil, nil, err
		}
		fds = append(fds, fd)
		bound = append(bound, name)
	}
	return fds, bound, nil
}

func formatPortList(ports []uint16) string {
	if len(ports) == 0 {
		return ""
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprintf("%d", p)
	}
	return strings.Join(parts, ",")
}
