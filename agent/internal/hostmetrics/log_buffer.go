package hostmetrics

import "time"

type Evidence struct {
	Source string   `json:"source"`
	Lines  []string `json:"lines"`
	Hit    int      `json:"hit"`
	Ports  []int    `json:"ports,omitempty"`
}

type HitCount struct {
	At   int64 `json:"at"`
	Hits int   `json:"hits"`
}
type Capture struct {
	Counts []HitCount `json:"counts"`
	First  Evidence   `json:"first"`
	Latest Evidence   `json:"latest"`
}
type batch struct {
	HitCount
	first, latest Evidence
}

// One bounded pair per 30-second sampling round, only while evidence is enabled.
type LogBuffer map[string][]batch

func (b LogBuffer) Snapshot(now time.Time) map[string]Capture {
	if b == nil {
		return nil
	}
	out := map[string]Capture{}
	for key, rows := range b {
		for len(rows) > 0 && rows[0].At <= now.Add(-5*time.Minute).UnixMilli() {
			rows[0] = batch{}
			rows = rows[1:]
		}
		if len(rows) == 0 {
			delete(b, key)
			continue
		}
		b[key] = rows
		c := Capture{First: rows[0].first, Latest: rows[len(rows)-1].latest}
		for _, row := range rows {
			c.Counts = append(c.Counts, row.HitCount)
		}
		out[key] = c
	}
	return out
}
