package main

import (
	"context"
	"slices"
)

// Exchanges are the internet exchanges each autonomous system has ports at, from PeeringDB's open data: a network at
// AMS-IX or DE-CIX meets Russian carriers there instead of through a chain of transits.
type Exchanges map[int][]int

func exchanges(ctx context.Context) (Exchanges, error) {
	var ports struct {
		Data []struct {
			ASN int `json:"asn"`
			IX  int `json:"ix_id"`
		} `json:"data"`
	}
	if err := get(ctx, "https://www.peeringdb.com/api/netixlan?fields=asn,ix_id", &ports); err != nil {
		return nil, err
	}
	e := Exchanges{}
	for _, p := range ports.Data {
		if !slices.Contains(e[p.ASN], p.IX) {
			e[p.ASN] = append(e[p.ASN], p.IX)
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
