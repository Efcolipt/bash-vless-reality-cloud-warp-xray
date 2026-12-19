package main

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Guide is a hoster in HosterGuide's open table (github.com/TelegaVPN/hosterguide-bench): its users' reviews, its own
// verdict on running a VPN there, its traffic policy, payment and price. Its Russian reachability is Red Atlas's, so
// it is not taken twice.
type Guide struct {
	Name        string   `json:"name"`
	Site        string   `json:"website_url"`
	Locations   []string `json:"locations"`
	VPNReady    *bool    `json:"vpn_ready"`
	Payment     []string `json:"payment_methods"`
	MinPriceRub *float64 `json:"min_price_rub"`
	Rating      *float64 `json:"avg_rating"`
	Reviews     int      `json:"reviews_count"`
	FUP         string   `json:"fup_policy"`
	Features    struct {
		RedAtlas *struct {
			URL string `json:"url"`
		} `json:"red_atlas"`
	} `json:"features"`
}

func guides(ctx context.Context) ([]Guide, error) {
	var body struct {
		Hosters []Guide `json:"hosters"`
	}
	err := get(ctx, "https://raw.githubusercontent.com/TelegaVPN/hosterguide-bench/main/docs/data.json", &body)
	return body.Hosters, err
}

// of is whether the entry is Red Atlas's hoster: the card it links or the same site.
func (g Guide) of(h Hoster) bool {
	if g.Features.RedAtlas != nil && strings.HasSuffix(strings.TrimSuffix(g.Features.RedAtlas.URL, "/"), "/h/"+h.ID) {
		return true
	}
	return h.Site != "" && domain(g.Site) == domain(h.Site)
}

// domain is a site's host without www.
func domain(site string) string {
	u, err := url.Parse(site)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(u.Hostname(), "www.")
}

// trafficOrder ranks HosterGuide's traffic policies from the worst for a VPN's steady traffic to the best.
var trafficOrder = map[string]float64{"hard_cap": 0, "channel_cap": 1, "soft_shape": 1, "fair_use": 2, "none": 3}

// traffic is the policy's rank, nil where HosterGuide does not know it.
func (g *Guide) traffic() *float64 {
	if g == nil {
		return nil
	}
	if rank, ok := trafficOrder[g.FUP]; ok {
		return &rank
	}
	return nil
}

// reviews is the users' rating on its 1 to 5 scale as a share, at the lower end of its 95 % interval, so one review
// weighs less than twenty with the same rating.
func (g *Guide) reviews() *float64 {
	if g == nil || g.Rating == nil || g.Reviews == 0 {
		return nil
	}
	return value(wilson((*g.Rating-1)/4, float64(g.Reviews)))
}

func (g *Guide) vpnReady() *float64 {
	switch {
	case g == nil || g.VPNReady == nil:
		return nil
	case *g.VPNReady:
		return value(1)
	default:
		return value(0)
	}
}

func (g *Guide) vpnCell() string {
	if g == nil || g.VPNReady == nil {
		return ""
	}
	return map[bool]string{true: "yes", false: "no"}[*g.VPNReady]
}

func (g *Guide) trafficCell() string {
	if g == nil || g.FUP == "unknown" {
		return ""
	}
	return strings.ReplaceAll(g.FUP, "_", " ")
}

func (g *Guide) reviewsCell() string {
	if g == nil || g.Rating == nil || g.Reviews == 0 {
		return ""
	}
	return fmt.Sprintf("%.2f (%d)", *g.Rating, g.Reviews)
}

// payWays are the ways to pay a hoster that matter from Russia, then a foreign card, by the names each source uses.
var payWays = []struct {
	name   string
	guide  []string
	atlas  func(Hoster) string
	russia bool
}{
	{"SBP", []string{"sbp"}, func(h Hoster) string { return answer(h.SBP) }, true},
	{"RU card", []string{"mir", "card_rf", "cards_rf"}, func(h Hoster) string { return answer(h.CardRu) }, true},
	{"crypto", []string{"crypto", "usdt"}, func(h Hoster) string { return answer(h.Crypto) }, true},
	{"foreign card", []string{"card_intl", "visa_mc", "paypal"}, func(h Hoster) string { return answer(h.CardForeign) }, false},
}

// ways are the ways to pay that Red Atlas or HosterGuide found; known is whether either says anything about payment.
func (r Row) ways() (names []string, known bool) {
	known = r.Guide != nil && len(r.Guide.Payment) > 0
	for _, way := range payWays {
		atlas := way.atlas(r.Hoster)
		known = known || atlas != ""
		if atlas != "" && atlas != "no" || r.Guide != nil && slices.ContainsFunc(way.guide, func(code string) bool {
			return slices.Contains(r.Guide.Payment, code)
		}) {
			names = append(names, way.name)
		}
	}
	return names, known
}

// payable counts the ways to pay from Russia, nil where neither source knows.
func (r Row) payable() *float64 {
	names, known := r.ways()
	if !known {
		return nil
	}
	n := 0.0
	for _, way := range payWays {
		if way.russia && slices.Contains(names, way.name) {
			n++
		}
	}
	return &n
}

func (r Row) payments() string {
	names, known := r.ways()
	if known && len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// price is the cheapest plan in rubles, Red Atlas's or else HosterGuide's.
func (r Row) price() *float64 {
	if r.PriceRub == nil && r.Guide != nil {
		return r.Guide.MinPriceRub
	}
	return r.PriceRub
}

// priceCell is Red Atlas's cheapest plan in the hoster's currency and the price in rubles.
func (r Row) priceCell() string {
	var parts []string
	if r.Price != nil && r.Price.Amount > 0 {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("%g %s %s", r.Price.Amount, r.Price.Currency, r.Price.Plan)))
	}
	if rub := r.price(); rub != nil {
		parts = append(parts, fmt.Sprintf("%.0f ₽", *rub))
	}
	return cell(strings.Join(parts, ", "))
}
