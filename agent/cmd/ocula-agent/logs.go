package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"reflect"
	"sync/atomic"
	"syscall"
	"time"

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

	updates := make(chan *protocol.LogCollection, 1)
	var stats atomic.Pointer[protocol.LogCollectionStats]
	stats.Store(&protocol.LogCollectionStats{State: "waiting_source"})
	rep := reporter.New(reporter.Config{
		HostSample: hostmetrics.New(cfg.HostMetrics),
		ServerURL:  cfg.Server, Token: cfg.Token, Mode: protocol.ModeLogs, AgentVersion: agentVersion,
		HeartbeatInterval: time.Duration(cfg.HeartbeatSec) * time.Second, Logger: logger,
		LogCollectionStats: stats.Load,
		OnLogCollection: func(source *protocol.LogCollection) {
			select {
			case <-updates:
			default:
			}
			updates <- source
		},
	})
	rep.Start()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		_ = rep.Close(shutdown)
	}()

	var (
		current *protocol.LogCollection
		cancel  context.CancelFunc
		done    chan struct{}
	)
	stopCollector := func() {
		if cancel != nil {
			cancel()
			<-done
			cancel = nil
		}
	}
	defer stopCollector()

	for {
		select {
		case <-ctx.Done():
			return nil
		case source := <-updates:
			if reflect.DeepEqual(current, source) {
				continue
			}
			stopCollector()
			current = source
			if source == nil {
				stats.Store(&protocol.LogCollectionStats{State: "waiting_source"})
				continue
			}
			var collector context.Context
			collector, cancel = context.WithCancel(ctx)
			done = make(chan struct{})
			go func(collector context.Context, source protocol.LogCollection, done chan struct{}, stop context.CancelFunc) {
				defer close(done)
				defer stop()
				config := logsource.CollectConfig{
					Source: source, StateDir: cfg.LogStateDir, Namespace: cfg.Server + "\x00" + cfg.Token,
					Poll: 500 * time.Millisecond, BatchSize: cfg.BatchSize,
				}
				stats.Store(&protocol.LogCollectionStats{State: "starting", Path: source.Path})
				err := logsource.Collect(collector, config, rep.SendLogBatch, func(value protocol.LogCollectionStats) {
					stats.Store(&value)
				})
				if err != nil && collector.Err() == nil {
					logger.Printf("[ocula-agent] log collection stopped: %v", err)
					value := *stats.Load()
					value.State = logsource.CollectionFailure(err)
					stats.Store(&value)
				}
			}(collector, *source, done, cancel)
		}
	}
}
