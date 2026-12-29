//go:build !setup

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type service struct{ agent *agent }

func (s service) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending, WaitHint: 25000}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Only installation waits for an ACK. Normal boot must tolerate an offline console.
	var payload object
	var receipt reply
	if len(args) == 2 && args[1] == verifyArgument {
		var err error
		payload, receipt, err = s.agent.heartbeat(ctx, sample, eventSummary)
		if err != nil {
			return true, verificationCode(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if payload != nil {
			if err := s.agent.applyPolicy(ctx, payload, receipt); err != nil {
				log.Print(err)
			}
		}
		s.agent.run(ctx)
	}()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for r := range requests {
		switch r.Cmd {
		case svc.Interrogate:
			changes <- r.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			cancel()
			<-done
			return false, 0
		}
	}
	return false, 0
}

func (a *agent) run(ctx context.Context) {
	if a.cfg.Capture != nil {
		a.network = newNetwork(a)
		a.network.run = captureFrames
		a.network.flows.LookupTCP = tcpOwners
		defer a.network.close()
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var next time.Time
	for {
		var err error
		if time.Now().After(next) {
			next = time.Now().Add(30 * time.Second)
			err = a.tick(ctx, sample, eventSummary)
		} else if a.logState != "error" {
			err = a.drain(ctx)
		}
		if err != nil && ctx.Err() == nil {
			log.Print(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	cfg, err := readConfig(filepath.Join(filepath.Dir(exe), "config.json"))
	if err != nil {
		log.Fatal(err)
	}
	if cfg.AutoIIS {
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			log.Fatal(err)
		}
		cfg.IIS = discoverIIS(filepath.Join(filepath.VolumeName(sys)+`\`, "inetpub", "logs", "LogFiles"), cfg.IIS)
	}
	a, err := newAgent(cfg, filepath.Dir(exe))
	if err != nil {
		log.Fatal(err)
	}
	a.enrich = a.enrichWindows
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--guard":
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
			defer cancel()
			if err := a.guard(ctx, filepath.Dir(exe)); err != nil {
				log.Fatal(err)
			}
			return
		case "--install":
			service, err := registerService(exe)
			if err != nil {
				log.Fatal(err)
			}
			service.Close()
			return
		case "--check":
			_, c := sample(counters{}, nil)
			time.Sleep(time.Second)
			s, _ := sample(c, nil)
			if cfg.Events {
				s.Events = eventSummary()
			}
			check := object{"host": s}
			if len(cfg.IIS) > 0 {
				check["iis"] = a.inspect(probe{Action: "discover"})["candidates"]
			}
			if err := json.NewEncoder(os.Stdout).Encode(check); err != nil {
				log.Fatal(err)
			}
			return
		case "--once":
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			for i := 0; i < 2; i++ {
				if err := a.tick(ctx, sample, eventSummary); err != nil {
					log.Fatal(err)
				}
			}
			fmt.Println("Ocula heartbeat acknowledged")
			return
		default:
			log.Fatal("usage: ocula-windows.exe [--check|--once|--install|--guard]")
		}
	}
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatal(err)
	}
	if isService {
		if err := svc.Run(serviceName, service{a}); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	a.run(ctx)
}
