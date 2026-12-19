package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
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
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	URL         string          `json:"url"`
	Site        string          `json:"site"`
	Countries   []string        `json:"countries"`
	Abroad      bool            `json:"abroad"`
	Trend7      *float64        `json:"trend7"`
	Price       *Price          `json:"price"`
	PriceRub    *float64        `json:"price_rub"`
	Hourly      json.RawMessage `json:"hourly"`
	SBP         json.RawMessage `json:"sbp"`
	CardRu      json.RawMessage `json:"card_ru"`
	CardForeign json.RawMessage `json:"card_foreign"`
	Crypto      json.RawMessage `json:"crypto"`
	KYC         json.RawMessage `json:"kyc"`
	IPChange    json.RawMessage `json:"ip_change"`
	Cut         Cut             `json:"cut"`
}

// Price is the cheapest plan Red Atlas found on the hoster's site, in the hoster's currency.
type Price struct {
	Amount   float64 `json:"amount"`
	Currency string  `json:"currency"`
	Plan     string  `json:"plan"`
	Note     string  `json:"note"`
	Source   string  `json:"source"`
	Checked  string  `json:"checked"`
}

// Cut is Red Atlas's test of the hoster's addresses for a connection cut after 16 KB, per network it tried.
type Cut struct {
	HasCut bool `json:"has_cut"`
	Nets   []struct {
		Type     string `json:"type"`
		Operator string `json:"operator"`
		Tested   int    `json:"tested"`
		Cut      int    `json:"cut"`
	} `json:"nets"`
}

// candidate is a hoster abroad in one of the countries.
func (h Hoster) candidate() bool {
	return h.Abroad && slices.ContainsFunc(h.Countries, func(c string) bool { return slices.Contains(countries, c) })
}

// priceCell is the cheapest plan in the hoster's currency and in rubles.
func (h Hoster) priceCell() string {
	var parts []string
	if h.Price != nil && h.Price.Amount > 0 {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("%g %s %s", h.Price.Amount, h.Price.Currency, h.Price.Plan)))
	}
	if h.PriceRub != nil {
		parts = append(parts, fmt.Sprintf("%.0f ₽", *h.PriceRub))
	}
	return cell(strings.Join(parts, ", "))
}

// payable counts the ways to pay from Russia Red Atlas found, nil where it found none of them either way.
func (h Hoster) payable() *float64 {
	known, ways := false, 0.0
	for _, raw := range []json.RawMessage{h.SBP, h.CardRu, h.Crypto} {
		if a := answer(raw); a != "" {
			known = true
			if a != "no" {
				ways++
			}
		}
	}
	if !known {
		return nil
	}
	return &ways
}

// payments lists the ways to pay from Russia Red Atlas found, with its note where it left one; empty where it found
// none of them either way.
func (h Hoster) payments() string {
	known := false
	var ways []string
	for _, way := range []struct {
		name   string
		answer json.RawMessage
	}{{"SBP", h.SBP}, {"RU card", h.CardRu}, {"foreign card", h.CardForeign}, {"crypto", h.Crypto}} {
		switch a := answer(way.answer); a {
		case "":
		case "no":
			known = true
		case "yes":
			known, ways = true, append(ways, way.name)
		default:
			known, ways = true, append(ways, way.name+" ("+a+")")
		}
	}
	if known && len(ways) == 0 {
		return "none"
	}
	return strings.Join(ways, ", ")
}

// cell is the 16 KB test per mobile operator: addresses cut of those tried.
func (c Cut) cell() string {
	type tally struct{ cut, tested int }
	var operators []string
	by := map[string]tally{}
	for _, n := range c.Nets {
		if n.Type != "mobile" {
			continue
		}
		t, seen := by[n.Operator]
		if !seen {
			operators = append(operators, n.Operator)
		}
		by[n.Operator] = tally{t.cut + n.Cut, t.tested + n.Tested}
	}
	cells := make([]string, len(operators))
	for i, o := range operators {
		cells[i] = fmt.Sprintf("%s %d/%d", o, by[o].cut, by[o].tested)
	}
	return strings.Join(cells, ", ")
}

func atlasHosters(ctx context.Context) ([]Hoster, error) {
	var body struct {
		Hosters []Hoster `json:"hosters"`
	}
	err := atlasGet(ctx, "/hosters", &body)
	return body.Hosters, err
}

// Subnet is one of a hoster's /24s with Red Atlas's verdict from Russia; it lists only the ones it has a verdict on.
// LiveAddresses is how many live addresses Red Atlas checked in it and ClosedAddresses how many of them Russia does
// not open; RussianOK of RussianTotal Russian networks opened the subnet.
type Subnet struct {
	Net             string `json:"net"`
	ASN             int    `json:"asn"`
	Status          string `json:"status"`
	LiveAddresses   int    `json:"y_total"`
	ClosedAddresses int    `json:"y_blocked"`
	RussianOK       int    `json:"ru_ok"`
	RussianTotal    int    `json:"ru_total"`
}

// openShare is the share of the subnet's live addresses that open from Russia, as Red Atlas counts its percentage;
// a subnet that only some Russian networks open counts by the share of those networks too, as a user sits on one.
func (s Subnet) openShare() float64 {
	share := 0.0
	switch {
	case s.LiveAddresses > 0:
		share = float64(s.LiveAddresses-s.ClosedAddresses) / float64(s.LiveAddresses)
	case s.Status == "open":
		share = 1
	}
	if s.Status == "partial" && s.RussianTotal > 0 {
		share *= float64(s.RussianOK) / float64(s.RussianTotal)
	}
	return share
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
