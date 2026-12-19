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
// antifilter.download sums it up, and Spamhaus's DROP lists of networks and autonomous systems run by criminals or
// hijacked.
type Lists struct {
	blocked []netip.Prefix
	drop    []netip.Prefix
	dropASN []int
}

// lists downloads the lists; a run without them would publish blocked or hijacked networks as clean.
func lists(ctx context.Context) (Lists, error) {
	var l Lists
	var data []byte
	if err := get(ctx, "https://antifilter.download/list/allyouneed.lst", &data); err != nil {
		return l, err
	}
	for line := range strings.Lines(string(data)) {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(line)); err == nil {
			l.blocked = append(l.blocked, prefix)
		}
	}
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
				l.drop = append(l.drop, prefix)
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

// blockedIn counts the subnets the register holds.
func (l Lists) blockedIn(subnets []Subnet) int {
	n := 0
	for _, s := range subnets {
		if s.in(l.blocked) {
			n++
		}
	}
	return n
}

// dropped is whether Spamhaus lists any of the subnets or their autonomous systems.
func (l Lists) dropped(subnets []Subnet) bool {
	return slices.ContainsFunc(subnets, func(s Subnet) bool {
		return s.in(l.drop) || slices.Contains(l.dropASN, s.ASN)
	})
}
