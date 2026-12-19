package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// Lists are what every hoster's subnets are checked against: Russia's register of blocked addresses as
// antifilter.download sums it up, Spamhaus's DROP lists of networks and autonomous systems run by criminals or hijacked,
// and FireHOL's addresses seen abusing others in the last 30 days, which services answer with captchas and bans.
type Lists struct {
	blocked ranges
	drop    ranges
	dropASN []int
	abuse   ranges
}

// ranges is a list of IPv4 ranges indexed by /24, so a subnet is looked up at once: a range inside a /24 marks that
// /24, a wider one is kept whole.
type ranges struct {
	slash24 map[netip.Prefix]bool
	wide    []netip.Prefix
}

func (r *ranges) add(p netip.Prefix) {
	switch {
	case !p.Addr().Is4():
	case p.Bits() >= 24:
		r.slash24[netip.PrefixFrom(p.Addr(), 24).Masked()] = true
	default:
		r.wide = append(r.wide, p)
	}
}

// holds is whether any address of the subnet is in the list.
func (r ranges) holds(s Subnet) bool {
	addr, err := netip.ParseAddr(s.Net)
	if err != nil {
		return false
	}
	slash24 := netip.PrefixFrom(addr, 24).Masked()
	return r.slash24[slash24] || slices.ContainsFunc(r.wide, func(p netip.Prefix) bool { return p.Overlaps(slash24) })
}

// lines reads a list of ranges, a CIDR or a bare address per line, comments skipped.
func lines(data []byte) ranges {
	r := ranges{slash24: map[netip.Prefix]bool{}}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if prefix, err := netip.ParsePrefix(line); err == nil {
			r.add(prefix)
		} else if addr, err := netip.ParseAddr(line); err == nil {
			r.add(netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return r
}

// lists downloads the lists; a run without them would publish blocked, hijacked or abused networks as clean.
func lists(ctx context.Context) (Lists, error) {
	l := Lists{drop: ranges{slash24: map[netip.Prefix]bool{}}}
	var data []byte
	if err := get(ctx, "https://antifilter.download/list/allyouneed.lst", &data); err != nil {
		return l, err
	}
	l.blocked = lines(data)
	if err := get(ctx, "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_abusers_30d.netset", &data); err != nil {
		return l, err
	}
	l.abuse = lines(data)
	// Both Spamhaus files are a JSON object per line, the last one their metadata.
	if err := get(ctx, "https://www.spamhaus.org/drop/drop_v4.json", &data); err != nil {
		return l, err
	}
	for entry := range bytes.Lines(data) {
		var e struct {
			CIDR string `json:"cidr"`
		}
		if json.Unmarshal(entry, &e) == nil {
			if prefix, err := netip.ParsePrefix(e.CIDR); err == nil {
				l.drop.add(prefix)
			}
		}
	}
	if err := get(ctx, "https://www.spamhaus.org/drop/asndrop.json", &data); err != nil {
		return l, err
	}
	for entry := range bytes.Lines(data) {
		var e struct {
			ASN int `json:"asn"`
		}
		if json.Unmarshal(entry, &e) == nil && e.ASN > 0 {
			l.dropASN = append(l.dropASN, e.ASN)
		}
	}
	return l, nil
}

// dropped is whether Spamhaus lists any of the subnets or their autonomous systems.
func (l Lists) dropped(subnets []Subnet) bool {
	return slices.ContainsFunc(subnets, func(s Subnet) bool {
		return l.drop.holds(s) || slices.Contains(l.dropASN, s.ASN)
	})
}
