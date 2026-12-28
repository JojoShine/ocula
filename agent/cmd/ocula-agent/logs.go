package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ocula/agent/internal/guard"
	"ocula/agent/internal/hostmetrics"
	"ocula/agent/internal/logsource"
	"ocula/agent/internal/protocol"
	"ocula/agent/internal/reporter"
)

func runLogs(cfg AgentConfig, logger *log.Logger) error {
	if cfg.Server == "" || cfg.Token == "" {
		return errors.New("logs mode requires a console URL and Agent token")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	updates := make(chan []protocol.LogCollection, 1)
	type worker struct {
		source protocol.LogCollection
		cancel context.CancelFunc
		done   chan struct{}
		stats  atomic.Pointer[protocol.LogCollectionStats]
	}
	workers := map[string]*worker{}
	var mu sync.Mutex
	var logsSoftwareAudit func() *hostmetrics.SoftwareAudit
	if cfg.HostMetrics != nil {
		logsSoftwareAudit = hostmetrics.NewSoftwareAuditor(0)
	}
	config := reporter.Config{
		HTTPClient:    cfg.client,
		HostSample:    hostmetrics.New(cfg.HostMetrics),
		SoftwareAudit: logsSoftwareAudit,
		ServerURL:     cfg.Server, Token: cfg.Token, Mode: cfg.Mode, AgentVersion: agentVersion,
		HeartbeatInterval: time.Duration(cfg.HeartbeatSec) * time.Second, Logger: logger,
		LogStats: func() []protocol.LogCollectionStats {
			mu.Lock()
			defer mu.Unlock()
			result := make([]protocol.LogCollectionStats, 0, len(workers))
			for _, w := range workers {
				result = append(result, *w.stats.Load())
			}
			return result
		},
		OnLogCollections: func(source []protocol.LogCollection) {
			select {
			case <-updates:
			default:
			}
			updates <- source
		},
	}
	var modules *moduleManager
	if cfg.Mode == protocol.ModeUnified {
		modules = newModuleManager(ctx, cfg, logger)
		config.HostSample = modules.sample
		config.SoftwareAudit = modules.softwareAudit
		config.Modules = modules.status
		if !cfg.DryRun {
			go guard.Start(ctx, cfg.Server, cfg.Token, os.Getenv("OCULA_GUARD_PROFILES"), logger, cfg.client)
			config.Reporting = &modules.reporting
			if runtime.GOOS == "linux" && strings.HasPrefix(cfg.Server, "https://") {
				config.Flows = &modules.flows
			}
		}
		config.OnPolicy = modules.apply
		config.BatchSize = cfg.BatchSize
		config.QueueCapacity = cfg.QueueCapacity
		config.FlushInterval = time.Duration(cfg.FlushIntervalMs) * time.Millisecond
	}
	rep := reporter.New(config)
	if modules != nil {
		modules.sink = rep
	}
	rep.Start()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		if err := rep.Close(shutdown); err != nil {
			logger.Printf("flush: %v", err)
		}
	}()

	reconcile := func(sources []protocol.LogCollection) {
		wanted := map[string]protocol.LogCollection{}
		for _, source := range sources {
			source.Path = filepath.Clean(source.Path)
			wanted[source.Path] = source
		}
		mu.Lock()
		defer mu.Unlock()
		for path, w := range workers {
			if next, ok := wanted[path]; ok && reflect.DeepEqual(w.source, next) {
				continue
			}
			w.cancel()
			<-w.done
			delete(workers, path)
		}
		for path, source := range wanted {
			if workers[path] != nil {
				continue
			}
			collector, cancel := context.WithCancel(ctx)
			w := &worker{source: source, cancel: cancel, done: make(chan struct{})}
			w.stats.Store(&protocol.LogCollectionStats{State: "starting", Path: path})
			workers[path] = w
			go func() {
				defer close(w.done)
				defer cancel()
				config := logsource.CollectConfig{
					Source: source, StateDir: cfg.LogStateDir, Namespace: cfg.Server + "\x00" + cfg.Token,
					Poll: 500 * time.Millisecond, BatchSize: cfg.BatchSize,
				}
				err := logsource.Collect(collector, config, rep.SendLogBatch, func(value protocol.LogCollectionStats) { w.stats.Store(&value) })
				if err != nil && collector.Err() == nil {
					logger.Printf("[ocula-agent] log collection stopped: %v", err)
					value := *w.stats.Load()
					value.State = logsource.CollectionFailure(err)
					w.stats.Store(&value)
				}
			}()
		}
	}
	defer reconcile(nil)
	if modules != nil {
		defer modules.shutdown()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case sources := <-updates:
			if len(sources) > 0 {
				logsource.PrepareFormats()
			}
			reconcile(sources)
		}
	}
}
