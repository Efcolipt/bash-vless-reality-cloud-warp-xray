package main

import (
	"context"
	"encoding/json"
	"time"
)

const atlas = "https://atlas.redline.ac/api/v1"

// atlasPace keeps Red Atlas within its 120 requests a minute from one address.
var atlasPace = time.NewTicker(time.Minute / 120)

func atlasGet(ctx context.Context, path string, v any) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-atlasPace.C:
	}
	return getJSON(ctx, atlas+path, v)
}

// Hoster is a row of Red Atlas's hoster list. Payment and terms come as true, false, null or a note in words.
type Hoster struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	URL       string          `json:"url"`
	Countries []string        `json:"countries"`
	Abroad    bool            `json:"abroad"`
	Measured  int             `json:"measured"`
	OpenPct   float64         `json:"open_pct"`
	Score     float64         `json:"score"`
	Trend7    *float64        `json:"trend7"`
	PriceRub  *float64        `json:"price_rub"`
	SBP       json.RawMessage `json:"sbp"`
	Crypto    json.RawMessage `json:"crypto"`
	CardRu    json.RawMessage `json:"card_ru"`
	KYC       json.RawMessage `json:"kyc"`
	IPChange  json.RawMessage `json:"ip_change"`
	Cut       struct {
		HasCut bool `json:"has_cut"`
	} `json:"cut"`
}

func atlasHosters(ctx context.Context) ([]Hoster, error) {
	var body struct {
		Hosters []Hoster `json:"hosters"`
	}
	err := atlasGet(ctx, "/hosters", &body)
	return body.Hosters, err
}

// atlasASNs are the autonomous systems Red Atlas counts as the hoster's own.
func atlasASNs(ctx context.Context, id string) ([]int, error) {
	var card struct {
		ASNs []struct {
			ASN int `json:"asn"`
		} `json:"asns"`
	}
	if err := atlasGet(ctx, "/hosters/"+id, &card); err != nil {
		return nil, err
	}
	asns := make([]int, 0, len(card.ASNs))
	for _, a := range card.ASNs {
		asns = append(asns, a.ASN)
	}
	return asns, nil
}

// atlasOpenSubnets are up to n of the hoster's subnets that open from Russia.
func atlasOpenSubnets(ctx context.Context, id string, n int) ([]string, error) {
	var body struct {
		Subnets []struct {
			Net    string `json:"net"`
			Status string `json:"status"`
		} `json:"subnets"`
	}
	if err := atlasGet(ctx, "/hosters/"+id+"/subnets", &body); err != nil {
		return nil, err
	}
	nets := make([]string, 0, n)
	for _, s := range body.Subnets {
		if s.Status == "open" && len(nets) < n {
			nets = append(nets, s.Net)
		}
	}
	return nets, nil
}

// Movers are the hosters whose subnets changed status in a day.
type Movers struct {
	Worse []struct {
		Name  string `json:"name"`
		Worse int    `json:"worse"`
	} `json:"worse"`
	Better []struct {
		Name   string `json:"name"`
		Better int    `json:"better"`
	} `json:"better"`
}

func atlasMovers(ctx context.Context) (Movers, error) {
	var body struct {
		Movers Movers `json:"movers_24h"`
	}
	err := atlasGet(ctx, "/summary", &body)
	return body.Movers, err
}
