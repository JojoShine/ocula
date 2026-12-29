package main

import "time"

type counters struct {
	startup            string
	times              map[uint32]procTime
	at                 time.Time
	idle, kernel, user uint64
	nic                int
	rx, tx             uint64
}

type drive struct {
	Path      string `json:"path"`
	Total     uint64 `json:"total"`
	Used      uint64 `json:"used"`
	Available uint64 `json:"available"`
}

type snapshot struct {
	Inventory *inventory         `json:"windowsInventory,omitempty"`
	Intel     object             `json:"intel,omitempty"`
	OSID      string             `json:"osId"`
	Name      string             `json:"osName"`
	Version   string             `json:"osVersion"`
	Interface string             `json:"interface"`
	IP        string             `json:"interfaceIp,omitempty"`
	Disk      string             `json:"disk"`
	Mounts    []drive            `json:"mounts,omitempty"`
	Values    map[string]float64 `json:"values"`
	Events    summary            `json:"windowsEvents,omitempty"`
}

// Windows kernel time includes idle time. Omit rates on warm-up or reset.
func rates(v map[string]float64, old, cur counters) {
	d := cur.at.Sub(old.at).Seconds()
	if old.at.IsZero() || d <= 0 {
		return
	}
	v["intervalSec"] = d
	if old.kernel > 0 && cur.kernel >= old.kernel && cur.user >= old.user && cur.idle >= old.idle {
		total := cur.kernel - old.kernel + cur.user - old.user
		idle := cur.idle - old.idle
		if total > 0 && idle <= total {
			v["cpuPct"] = 100 * float64(total-idle) / float64(total)
		}
	}
	if cur.nic != 0 && cur.nic == old.nic && cur.rx >= old.rx && cur.tx >= old.tx {
		v["rxBps"] = float64(cur.rx-old.rx) / d
		v["txBps"] = float64(cur.tx-old.tx) / d
	}
}
