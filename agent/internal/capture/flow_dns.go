package capture

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

type dnsEntry struct {
	name   string
	expiry time.Time
}
type question struct {
	key      tuple
	id, kind uint16
}
type dnsCache struct {
	queries map[question]dnsEntry
	names   map[netip.Addr]dnsEntry
	sweep   time.Time
}

func newDNSCache() *dnsCache {
	return &dnsCache{queries: make(map[question]dnsEntry), names: make(map[netip.Addr]dnsEntry)}
}

func (d *dnsCache) lookup(a netip.Addr, now time.Time) string {
	e := d.names[a]
	if e.expiry.After(now) {
		return e.name
	}
	return ""
}

// Bound label lengths, backward pointers and work per DNS response.
func dnsName(b []byte, p int) (string, int) {
	var labels []string
	end, length := 0, 0
	for hops := 0; hops < 48 && p < len(b); hops++ {
		size := int(b[p])
		p++
		if size == 0 {
			if end == 0 {
				end = p
			}
			return strings.ToLower(strings.Join(labels, ".")), end
		}
		if size&192 == 192 && p < len(b) {
			next := (size&63)*256 + int(b[p])
			if next >= p-1 {
				break
			}
			if end == 0 {
				end = p + 1
			}
			p = next
			continue
		}
		length += size + 1
		if size > 63 || p+size > len(b) || length > 254 {
			break
		}
		for _, c := range b[p : p+size] {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", 0
			}
		}
		labels = append(labels, string(b[p:p+size]))
		p += size
	}
	return "", 0
}

func (d *dnsCache) observe(k tuple, out bool, b []byte, now time.Time) {
	if len(b) < 17 || len(b) > 4096 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if (flags&0x8000 == 0) != out || flags&0x7a0f != 0 {
		return
	}
	name, p := dnsName(b, 12)
	if name == "" || p+4 > len(b) || binary.BigEndian.Uint16(b[p+2:]) != 1 {
		return
	}
	kind := binary.BigEndian.Uint16(b[p:])
	p += 4
	if kind != 1 && kind != 28 {
		return
	}
	q := question{k, binary.BigEndian.Uint16(b), kind}
	if out {
		if len(d.queries) >= 512 {
			clear(d.queries)
		}
		d.queries[q] = dnsEntry{name, now.Add(10 * time.Second)}
		return
	}
	e := d.queries[q]
	if !e.expiry.After(now) || name != e.name {
		return
	}
	delete(d.queries, q)
	// Parse before committing. A malformed tail must not leave partial answers.
	type answer struct {
		owner, alias string
		ip           netip.Addr
		ttl          uint32
	}
	var answers []answer
	if binary.BigEndian.Uint16(b[6:]) > 16 {
		return
	}
	for i := 0; i < min(16, int(binary.BigEndian.Uint16(b[6:]))); i++ {
		owner, o := dnsName(b, p)
		if owner == "" || o+10 > len(b) {
			return
		}
		typ := binary.BigEndian.Uint16(b[o:])
		ttl := min(uint32(600), binary.BigEndian.Uint32(b[o+4:]))
		size := int(binary.BigEndian.Uint16(b[o+8:]))
		p = o + 10 + size
		if p > len(b) {
			return
		}
		if binary.BigEndian.Uint16(b[o+2:]) != 1 {
			continue
		}
		if typ == 5 {
			alias, end := dnsName(b, o+10)
			if alias == "" || end != p {
				return
			}
			answers = append(answers, answer{owner: owner, alias: alias, ttl: ttl})
			continue
		}
		if typ != kind || ttl == 0 || !(typ == 1 && size == 4 || typ == 28 && size == 16) {
			continue
		}
		ip, ok := netip.AddrFromSlice(b[o+10 : p])
		if ok {
			answers = append(answers, answer{owner: owner, ip: ip.Unmap(), ttl: ttl})
		}
	}
	// Follow only the chain rooted at the matched question, regardless of RR order.
	target, ttl := name, uint32(600)
	for hops := 0; hops <= len(answers); hops++ {
		alias := ""
		for _, a := range answers {
			if a.owner == target && a.alias != "" {
				if alias != "" && alias != a.alias {
					return
				}
				alias = a.alias
				ttl = min(ttl, a.ttl)
			}
		}
		if ttl == 0 {
			return
		}
		if alias != "" {
			target = alias
			continue
		}
		for _, a := range answers {
			if a.owner != target || !a.ip.IsValid() {
				continue
			}
			entry := dnsEntry{name, now.Add(time.Duration(min(ttl, a.ttl)) * time.Second)}
			other, exists := d.names[a.ip]
			if !exists && len(d.names) >= 1024 {
				if now.Before(d.sweep) {
					continue
				}
				d.sweep = now.Add(time.Second)
				for addr, cached := range d.names {
					if !cached.expiry.After(now) {
						delete(d.names, addr)
					}
				}
				if len(d.names) >= 1024 {
					continue
				}
			}
			if other.expiry.After(now) && other.name != name {
				entry.name = ""
				if other.expiry.After(entry.expiry) {
					entry.expiry = other.expiry
				}
			}
			d.names[a.ip] = entry
		}
		return
	}
}

// TCP DNS uses length-prefixed messages. Never retain or guess partial streams.
func (d *dnsCache) transport(k tuple, out bool, b []byte, now time.Time) {
	if k.proto == 17 {
		if len(b) < 8 {
			return
		}
		end := int(binary.BigEndian.Uint16(b[4:]))
		if end >= 8 && end <= len(b) {
			d.observe(k, out, b[8:end], now)
		}
		return
	}
	if len(b) < 20 {
		return
	}
	offset := int(b[12]>>4) * 4
	if offset < 20 || offset > len(b) {
		return
	}
	b = b[offset:]
	for n := 0; n < 4 && len(b) >= 2; n++ {
		size := int(binary.BigEndian.Uint16(b))
		if size < 17 || size > 4096 || size+2 > len(b) {
			return
		}
		d.observe(k, out, b[2:2+size], now)
		b = b[2+size:]
	}
}
