package capture

import "time"

func (m *FlowMeter) processOwners(counts map[tuple]volume, budget time.Duration) map[tuple]string {
	if m.LookupTCP == nil {
		return nil
	}
	names := map[tuple]string{}
	for pair, name := range m.LookupTCP(time.Now().Add(budget)) {
		k := tuple{pair[0], pair[1], 6}
		if v, ok := counts[k]; ok && !v.closed && !v.reused {
			names[k] = name
		}
	}
	return names
}
