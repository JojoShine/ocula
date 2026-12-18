package reporter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ocula/agent/internal/protocol"
)

type testMeter struct {
	pending *protocol.FlowBatch
}

func (m *testMeter) Snapshot() (bool, *protocol.FlowBatch) { return true, m.pending }
func (m *testMeter) Apply(epoch, retired string, options ...bool) {
	if epoch == m.pending.Epoch && retired == m.pending.ID {
		m.pending = nil
	}
}

func TestFlowReceipts(t *testing.T) {
	for _, tc := range []struct {
		reply           string
		age             time.Duration
		retired, failed bool
	}{
		{"", time.Minute, false, false},
		{`,"flowReject":"other"`, time.Minute, false, false},
		{`,"flowAck":"other"`, time.Minute, false, false},
		{`,"flowAck":"sent"`, time.Minute, true, false},
		{`,"flowReject":"sent"`, time.Minute, true, true},
		{"", 11 * time.Minute, true, true},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Write([]byte(`{"ok":true,"policy":{"network":true},"flowEpoch":"active"` + tc.reply + "}"))
		}))
		m := &testMeter{pending: &protocol.FlowBatch{Epoch: "active", ID: "sent", Start: time.Now().Add(-tc.age).UnixMilli()}}
		r := New(Config{Mode: protocol.ModeUnified, ServerURL: server.URL, Flows: m})
		err := r.SendHeartbeat(context.Background())
		server.Close()
		if err != nil || (m.pending == nil) != tc.retired || (r.Stats().FailedBatches > 0) != tc.failed {
			t.Fatalf("receipt %+v: pending=%v stats=%d err=%v", tc, m.pending != nil, r.Stats().FailedBatches, err)
		}
	}
}
