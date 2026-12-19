package main

import (
	"context"
	"encoding/json"
	"net/netip"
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

// candidate is a hoster abroad in one of the countries with no 16 KB cut on any network Red Atlas tried.
func (h Hoster) candidate() bool {
	return h.Abroad && !h.Cut.HasCut && slices.ContainsFunc(h.Countries, func(c string) bool {
		return slices.Contains(countries, c)
	})
}

func atlasHosters(ctx context.Context) ([]Hoster, error) {
	var body struct {
		Hosters []Hoster `json:"hosters"`
	}
	err := atlasGet(ctx, "/hosters", &body)
	return body.Hosters, err
}

// Subnet is one of a hoster's /24s with Red Atlas's verdict from Russia; it lists only the ones it has a verdict on.
type Subnet struct {
	Net    string `json:"net"`
	ASN    int    `json:"asn"`
	Status string `json:"status"`
}

// in is whether one of the prefixes holds the subnet.
func (s Subnet) in(prefixes []netip.Prefix) bool {
	addr, err := netip.ParseAddr(s.Net)
	return err == nil && slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func atlasSubnets(ctx context.Context, id string) ([]Subnet, error) {
	var body struct {
		Subnets []Subnet `json:"subnets"`
	}
	err := atlasGet(ctx, "/hosters/"+id+"/subnets", &body)
	return body.Subnets, err
}

// asns are the subnets' autonomous systems; Red Atlas leaves the ASN at 0 for a subnet it has not tied to one yet.
func asns(subnets []Subnet) []int {
	var all []int
	for _, s := range subnets {
		if s.ASN > 0 {
			all = append(all, s.ASN)
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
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
