package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ocula/agent/enroll"
	"ocula/agent/internal/capture"
	"ocula/agent/internal/detector"
	"ocula/agent/internal/guard"
	"ocula/agent/internal/hostmetrics"
	"ocula/agent/internal/normalize"
	"ocula/agent/internal/protocol"
	"ocula/agent/internal/reporter"
)

const agentVersion = "0.5.40"

type AgentConfig struct {
	Trust              *enroll.Trust `json:"trust,omitempty"`
	TrustFile          string        `json:"trustFile,omitempty"`
	client             *http.Client
	RiskHTTPPackets    bool                `json:"riskHttpPackets,omitempty"`
	PassiveHTTPHost    string              `json:"passiveHttpHost,omitempty"`
	PassiveHTTPPaths   []string            `json:"passiveHttpPaths,omitempty"`
	RiskBusinessFields bool                `json:"riskBusinessFields"`
	HostMetrics        *hostmetrics.Config `json:"hostMetrics,omitempty"`

	Mode                string `json:"mode"`
	Listen              string `json:"listen"`
	Target              string `json:"target"`
	Server              string `json:"server"`
	Token               string `json:"token"`
	HARPath             string `json:"har"`
	Iface               string `json:"iface"`
	Ports               string `json:"ports"`
	Salt                string `json:"salt"`
	QueueCapacity       int    `json:"queueCapacity"`
	BatchSize           int    `json:"batchSize"`
	FlushIntervalMs     int    `json:"flushIntervalMs"`
	HeartbeatSec        int    `json:"heartbeatSec"`
	LogStateDir         string `json:"logStateDir"`
	MaxInspectBytes     int    `json:"maxInspectBytes"`
	IncludeEphemeralRaw bool   `json:"includeEphemeralRaw"`
	RawEvidenceHost     string `json:"rawEvidenceHost"`
	DryRun              bool   `json:"dryRun"`
}

func defaultConfig() AgentConfig {
	return AgentConfig{
		Mode:                protocol.ModeProxy,
		Listen:              ":18080",
		Target:              "http://127.0.0.1:18090",
		Server:              "http://127.0.0.1:3000",
		Iface:               "lo",
		Ports:               "auto",
		Salt:                normalize.DefaultSalt,
		QueueCapacity:       reporter.DefaultQueueCapacity,
		BatchSize:           reporter.DefaultBatchSize,
		FlushIntervalMs:     int(reporter.DefaultFlushInterval / time.Millisecond),
		HeartbeatSec:        int(reporter.DefaultHeartbeatInterval / time.Second),
		LogStateDir:         "/var/lib/ocula-agent-logs",
		MaxInspectBytes:     capture.MaxInspectBytes,
		IncludeEphemeralRaw: true,
	}
}

func loadConfigFile(path string, cfg *AgentConfig) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, cfg)
}

func applyEnvOverrides(cfg *AgentConfig) {
	if v := strings.TrimSpace(os.Getenv("OCULA_MODE")); v != "" {
		cfg.Mode = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_LISTEN")); v != "" {
		cfg.Listen = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_TARGET")); v != "" {
		cfg.Target = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_SERVER")); v != "" {
		cfg.Server = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_TOKEN")); v != "" {
		cfg.Token = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_HAR")); v != "" {
		cfg.HARPath = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_IFACE")); v != "" {
		cfg.Iface = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_PORTS")); v != "" {
		cfg.Ports = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_SALT")); v != "" {
		cfg.Salt = v
	}
	if v := strings.TrimSpace(os.Getenv("OCULA_EPHEMERAL_PLAINTEXT")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.IncludeEphemeralRaw = b
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--guard-firewall" {
		if guard.ServeFirewall(os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		return
	}
	logger := log.New(os.Stdout, "", log.LstdFlags)

	var (
		flagMode               string
		flagListen             string
		flagTarget             string
		flagServer             string
		flagToken              string
		flagHAR                string
		flagIface              string
		flagPorts              string
		flagConfig             string
		flagSalt               string
		flagEphemeralPlaintext bool
		flagDryRun             bool
		flagShowVer            bool
	)

	flag.StringVar(&flagMode, "mode", "", "Capture mode: proxy | mirror | replay | sniff | logs | unified")
	flag.StringVar(&flagListen, "listen", "", "Listen address for proxy/mirror mode (e.g. :18080)")
	flag.StringVar(&flagTarget, "target", "", "Upstream target URL for proxy mode (e.g. http://127.0.0.1:18090)")
	flag.StringVar(&flagServer, "server", "", "Ocula console base URL (e.g. http://127.0.0.1:3000)")
	flag.StringVar(&flagToken, "token", "", "Agent bearer token (ocula_agt_...)")
	flag.StringVar(&flagHAR, "har", "", "Path to HAR 1.2 or JSON sample file for replay mode")
	flag.StringVar(&flagIface, "iface", "", "Network interface(s) for sniff mode (default lo; comma-separated or all/any)")
	flag.StringVar(&flagPorts, "ports", "", "Target TCP ports for sniff mode (default auto; or comma-separated e.g. 3000,8080,31012)")
	join := flag.String("enroll-file", "", "One-time installation file (or - for stdin), requires a new --config")
	profile := flag.String("trust-file", "", "Public .ocula trust profile for an existing Agent")
	flag.StringVar(&flagConfig, "config", "", "Path to JSON config file")
	flag.StringVar(&flagSalt, "salt", "", "Salt for path ID token hashing")
	flag.BoolVar(&flagEphemeralPlaintext, "ephemeral-plaintext", true, "Include truncated ephemeral plaintext snippets on events with sensitive findings")
	flag.BoolVar(&flagDryRun, "dry-run", false, "In replay mode, print masked JSON summary instead of posting to server")
	flag.BoolVar(&flagShowVer, "version", false, "Print version and exit")
	flag.Parse()

	if flagShowVer {
		fmt.Printf("ocula-agent %s\n", agentVersion)
		return
	}

	cfg := defaultConfig()

	configPath := flagConfig
	if configPath == "" {
		configPath = strings.TrimSpace(os.Getenv("OCULA_CONFIG"))
	}
	if configPath != "" && *join == "" {
		if err := loadConfigFile(configPath, &cfg); err != nil {
			logger.Fatalf("failed to load config %s: %v", configPath, err)
		}
	}

	applyEnvOverrides(&cfg)

	// Explicitly set CLI flags take highest precedence.
	setFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})
	if setFlags["mode"] {
		cfg.Mode = flagMode
	}
	if setFlags["listen"] {
		cfg.Listen = flagListen
	}
	if setFlags["target"] {
		cfg.Target = flagTarget
	}
	if setFlags["server"] {
		cfg.Server = flagServer
	}
	if setFlags["token"] {
		cfg.Token = flagToken
	}
	if setFlags["har"] {
		cfg.HARPath = flagHAR
	}
	if setFlags["iface"] {
		cfg.Iface = flagIface
	}
	if setFlags["ports"] {
		cfg.Ports = flagPorts
	}
	if setFlags["salt"] {
		cfg.Salt = flagSalt
	}
	if setFlags["ephemeral-plaintext"] {
		cfg.IncludeEphemeralRaw = flagEphemeralPlaintext
	}
	if setFlags["dry-run"] {
		cfg.DryRun = flagDryRun
	}

	if *profile != "" {
		cfg.TrustFile = *profile
	}
	if *join != "" {
		if flagConfig == "" || cfg.Token != "" || setFlags["server"] || cfg.TrustFile != "" || cfg.DryRun {
			logger.Fatal("安装码需要指定新的 --config，请勿同时指定 Token、地址、信任文件或 dry-run")
		}
		if err := installAgent(*join, flagConfig, flagMode, cfg); err != nil {
			logger.Fatal(err)
		}
		logger.Print("控制台已确认心跳。后续请使用 --config 启动探针。")
		return
	}
	if err := configureTrust(configPath, &cfg); err != nil {
		logger.Fatal(err)
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.RawEvidenceHost != "" && cfg.Mode != protocol.ModeSniff && cfg.Mode != protocol.ModeUnified {
		logger.Fatal("rawEvidenceHost is supported only in sniff or unified mode")
	}
	switch cfg.Mode {
	case protocol.ModeProxy, protocol.ModeMirror, protocol.ModeReplay, protocol.ModeSniff, protocol.ModeLogs, protocol.ModeUnified:
	default:
		logger.Fatalf("unsupported --mode %q (expected proxy|mirror|replay|sniff|logs|unified)", cfg.Mode)
	}

	if cfg.Mode == protocol.ModeUnified {
		if runtime.GOOS != "linux" {
			logger.Fatal("unified mode requires Linux")
		}
		if cfg.LogStateDir == "/var/lib/ocula-agent-logs" {
			cfg.LogStateDir = "/var/lib/ocula-agent-unified"
		}
		detector.ConfigureBehaviorKey(cfg.Token)
	}
	if cfg.Mode == protocol.ModeLogs || cfg.Mode == protocol.ModeUnified {
		if err := runLogs(cfg, logger); err != nil {
			logger.Fatalf("log Agent: %v", err)
		}
		return
	}

	if cfg.Mode != protocol.ModeReplay {
		detector.ConfigureBehaviorKey(cfg.Token)
	}
	var softwareAudit func() *hostmetrics.SoftwareAudit
	if cfg.HostMetrics != nil {
		softwareAudit = hostmetrics.NewSoftwareAuditor(0)
	}
	rep := reporter.New(reporter.Config{
		HTTPClient:        cfg.client,
		HostSample:        hostmetrics.New(cfg.HostMetrics),
		SoftwareAudit:     softwareAudit,
		ServerURL:         cfg.Server,
		Token:             cfg.Token,
		Mode:              cfg.Mode,
		AgentVersion:      agentVersion,
		QueueCapacity:     cfg.QueueCapacity,
		BatchSize:         cfg.BatchSize,
		FlushInterval:     time.Duration(cfg.FlushIntervalMs) * time.Millisecond,
		HeartbeatInterval: time.Duration(cfg.HeartbeatSec) * time.Second,
		Logger:            logger,
	})

	if cfg.Mode == protocol.ModeReplay {
		if err := runReplay(cfg, rep, logger); err != nil {
			logger.Fatalf("replay failed: %v", err)
		}
		return
	}

	if cfg.Mode == protocol.ModeSniff {
		if err := runSniff(cfg, rep, logger); err != nil {
			logger.Fatalf("sniff failed: %v", err)
		}
		return
	}

	var handler http.Handler
	var err error
	if cfg.Mode == protocol.ModeProxy {
		handler, err = capture.NewProxyHandler(capture.ProxyConfig{
			TargetURL:           cfg.Target,
			MaxInspectBytes:     cfg.MaxInspectBytes,
			Salt:                cfg.Salt,
			IncludeEphemeralRaw: cfg.IncludeEphemeralRaw,
		}, rep)
		if err != nil {
			logger.Fatalf("init proxy handler: %v", err)
		}
		logger.Printf("ocula-agent v%s starting in PROXY mode | listen=%s target=%s server=%s ephemeralPlaintext=%v",
			agentVersion, cfg.Listen, cfg.Target, cfg.Server, cfg.IncludeEphemeralRaw)
	} else {
		handler = capture.NewMirrorHandler(capture.MirrorConfig{
			MaxInspectBytes:     cfg.MaxInspectBytes,
			Salt:                cfg.Salt,
			IncludeEphemeralRaw: cfg.IncludeEphemeralRaw,
		}, rep)
		logger.Printf("ocula-agent v%s starting in MIRROR mode | listen=%s server=%s ephemeralPlaintext=%v",
			agentVersion, cfg.Listen, cfg.Server, cfg.IncludeEphemeralRaw)
	}

	rep.Start()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Printf("received signal %s, shutting down gracefully...", sig)
	case err := <-errCh:
		if err != nil {
			logger.Printf("http server error: %v", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("http server shutdown warning: %v", err)
	}
	if err := rep.Close(shutdownCtx); err != nil {
		logger.Printf("reporter flush warning: %v", err)
	}
	stats := rep.Stats()
	logger.Printf("shutdown complete | sentEvents=%d sentBatches=%d dropped=%d failedBatches=%d",
		stats.SentEvents, stats.SentBatches, stats.DroppedCount, stats.FailedBatches)
}

func runReplay(cfg AgentConfig, rep *reporter.Reporter, logger *log.Logger) error {
	if cfg.HARPath == "" {
		return fmt.Errorf("--har <path> is required in replay mode")
	}
	events, err := capture.ParseHARFile(cfg.HARPath, cfg.Salt, cfg.IncludeEphemeralRaw)
	if err != nil {
		return err
	}

	if cfg.DryRun || strings.TrimSpace(cfg.Server) == "" {
		summary := map[string]any{
			"mode":         protocol.ModeReplay,
			"agentVersion": agentVersion,
			"eventCount":   len(events),
			"events":       events,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(summary)
	}

	batchSize := cfg.BatchSize
	if batchSize <= 0 || batchSize > 500 {
		batchSize = reporter.DefaultBatchSize
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	sent := 0
	for i := 0; i < len(events); i += batchSize {
		end := i + batchSize
		if end > len(events) {
			end = len(events)
		}
		if err := rep.SendBatch(ctx, events[i:end]); err != nil {
			return fmt.Errorf("send batch %d..%d: %w", i, end, err)
		}
		sent += end - i
	}
	logger.Printf("replay complete | har=%s sentEvents=%d server=%s", cfg.HARPath, sent, cfg.Server)
	return nil
}

func runSniff(cfg AgentConfig, rep *reporter.Reporter, logger *log.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var basePath string
	if serverURL, err := url.Parse(strings.TrimSpace(cfg.Server)); err == nil {
		basePath = strings.TrimRight(serverURL.Path, "/")
	}

	started := false
	err := capture.RunSniff(ctx, capture.SniffConfig{
		Iface:               cfg.Iface,
		Ports:               cfg.Ports,
		OculaBasePath:       basePath,
		MaxInspectBytes:     cfg.MaxInspectBytes,
		Salt:                cfg.Salt,
		IncludeEphemeralRaw: cfg.IncludeEphemeralRaw,
		RawEvidenceHost:     cfg.RawEvidenceHost,
		Logger:              logger,
		OnReady: func() {
			started = true
			rep.Start()
			logger.Printf("ocula-agent v%s starting in SNIFF mode | iface=%s ports=%s server=%s ephemeralPlaintext=%v",
				agentVersion, cfg.Iface, cfg.Ports, cfg.Server, cfg.IncludeEphemeralRaw)
		},
	}, rep)

	if started {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if flushErr := rep.Close(shutdownCtx); flushErr != nil {
			logger.Printf("reporter flush warning: %v", flushErr)
		}
		stats := rep.Stats()
		logger.Printf("shutdown complete | sentEvents=%d sentBatches=%d dropped=%d failedBatches=%d",
			stats.SentEvents, stats.SentBatches, stats.DroppedCount, stats.FailedBatches)
	}
	return err
}
