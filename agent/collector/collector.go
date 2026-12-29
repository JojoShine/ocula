// Package collector exposes the shared HTTP and flow pipeline to the Windows service.
package collector

import (
	"ocula/agent/internal/capture"
	"ocula/agent/internal/protocol"
	"ocula/agent/internal/reporter"
)

type StreamConfig = capture.StreamConfig
type Stream = capture.HTTPStreamReassembler
type FlowMeter = capture.FlowMeter
type ReportingPolicy = protocol.ReportingPolicy
type Event = protocol.IngestEvent
type BatchConfig = reporter.Config
type Sender = reporter.Reporter

func NewStream(c StreamConfig, sink capture.EventSink) *Stream {
	return capture.NewHTTPStreamReassembler(c, sink)
}
func NewSender(c BatchConfig) *Sender { return reporter.New(c) }
