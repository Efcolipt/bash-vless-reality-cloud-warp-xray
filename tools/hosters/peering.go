package main

import (
	"context"
	"slices"
)

// Exchanges are the internet exchanges each autonomous system has ports at, from PeeringDB's open data: a network at
// AMS-IX or DE-CIX meets Russian carriers there instead of through a chain of transits.
type Exchanges map[int][]int

func exchanges(ctx context.Context) (Exchanges, error) {
	var nets struct {
		Data []struct {
			ID  int `json:"id"`
			ASN int `json:"asn"`
		} `json:"data"`
	}
	if err := get(ctx, "https://www.peeringdb.com/api/net?fields=id,asn", &nets); err != nil {
		return nil, err
	}
	var ports struct {
		Data []struct {
			Net int `json:"net_id"`
			IX  int `json:"ix_id"`
		} `json:"data"`
	}
	if err := get(ctx, "https://www.peeringdb.com/api/netixlan?fields=net_id,ix_id", &ports); err != nil {
		return nil, err
	}
	asn := make(map[int]int, len(nets.Data))
	for _, n := range nets.Data {
		asn[n.ID] = n.ASN
	}
	e := Exchanges{}
	for _, p := range ports.Data {
		if a := asn[p.Net]; a > 0 && !slices.Contains(e[a], p.IX) {
			e[a] = append(e[a], p.IX)
		}
	}
	return e, nil
}

// at counts the exchanges any of the networks has ports at; nil without PeeringDB.
func (e Exchanges) at(asns []int) *int {
	if e == nil {
		return nil
	}
	var seen []int
	for _, a := range asns {
		for _, ix := range e[a] {
			if !slices.Contains(seen, ix) {
				seen = append(seen, ix)
			}
		}
	}
	n := len(seen)
	return &n
}
