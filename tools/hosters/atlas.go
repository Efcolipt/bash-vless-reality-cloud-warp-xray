package main

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

const atlas = "https://atlas.redline.ac/api/v1"

// atlasPace is half Red Atlas's documented 120 requests a minute: at the full rate it answered 429 from a GitHub
// runner, whose address other jobs share.
var atlasPace = time.NewTicker(time.Second)

func atlasWait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-atlasPace.C:
		return nil
	}
}

func atlasGet(ctx context.Context, path string, v any) error {
	return request{url: atlas + path, pace: atlasWait}.do(ctx, v)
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

// Subnets are what one call tells about a hoster's network: its autonomous systems and up to three subnets that open
// from Russia.
type Subnets struct {
	ASNs []int
	Open []string
}

func atlasSubnets(ctx context.Context, id string) (Subnets, error) {
	var body struct {
		Subnets []struct {
			Net    string `json:"net"`
			ASN    int    `json:"asn"`
			Status string `json:"status"`
		} `json:"subnets"`
	}
	if err := atlasGet(ctx, "/hosters/"+id+"/subnets", &body); err != nil {
		return Subnets{}, err
	}
	var s Subnets
	for _, n := range body.Subnets {
		// Red Atlas leaves the ASN at 0 for a subnet it has not tied to a network yet.
		if n.ASN > 0 {
			s.ASNs = append(s.ASNs, n.ASN)
		}
		if n.Status == "open" && len(s.Open) < 3 {
			s.Open = append(s.Open, n.Net)
		}
	}
	slices.Sort(s.ASNs)
	s.ASNs = slices.Compact(s.ASNs)
	return s, nil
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
