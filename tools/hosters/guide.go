package main

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Guide is a hoster in HosterGuide's open table (github.com/TelegaVPN/hosterguide-bench): its users' reviews, its scores
// for unlocking services and for the hardware, its traffic policy, payment, price, promo code and trial, and its editors'
// verdict on running a VPN there, shown but not scored as nothing measures it. Its Russian reachability is Red Atlas's,
// so it is not taken twice.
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
	PromoCode   string   `json:"promo_code"`
	PromoText   string   `json:"promo_text"`
	TrialDays   int      `json:"trial_days"`
	IPv4        *bool    `json:"ipv4_included"`
	Founded     int      `json:"founded_year"`
	Hourly      *bool    `json:"hourly_billing"`
	IPChange    string   `json:"ip_change_policy"`
	Scores      struct {
		IPUnlock  *float64 `json:"ip_unlock_quality"`
		Hardware  *float64 `json:"hardware"`
		Lab       int      `json:"lab_runs"`
		Telegram  int      `json:"telegram_runs"`
		Community int      `json:"community_runs"`
	} `json:"score_breakdown"`
	Features struct {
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

// trafficPolicy is HosterGuide's traffic policy, or else the one read on the hoster's site.
func (r Row) trafficPolicy() string {
	if r.Guide != nil && r.Guide.FUP != "" && r.Guide.FUP != "unknown" {
		return r.Guide.FUP
	}
	if r.Facts != nil && r.Facts.Traffic != nil {
		return r.Facts.Traffic.Policy
	}
	return ""
}

// traffic is the policy's rank, nil where no source knows it.
func (r Row) traffic() *float64 {
	if rank, ok := trafficOrder[r.trafficPolicy()]; ok {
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

// unlock and hardware are HosterGuide's scores where its bench.sh ran on the hoster's servers; elsewhere they hold the
// same default for every hoster, which says nothing.
func (g *Guide) unlock() *float64 {
	if !g.benched() {
		return nil
	}
	return g.Scores.IPUnlock
}

func (g *Guide) hardware() *float64 {
	if !g.benched() {
		return nil
	}
	return g.Scores.Hardware
}

func (g *Guide) benched() bool {
	return g != nil && g.Scores.Lab+g.Scores.Telegram+g.Scores.Community > 0
}

// termsCell is the promo code, the trial, whether an IPv4 address comes with the plan, and the year the hoster began.
func (g *Guide) termsCell() string {
	if g == nil {
		return ""
	}
	var parts []string
	if g.PromoCode != "" {
		parts = append(parts, strings.TrimSpace("code "+g.PromoCode+" "+g.PromoText))
	}
	if g.TrialDays > 0 {
		parts = append(parts, fmt.Sprintf("trial %d d", g.TrialDays))
	}
	if g.IPv4 != nil && !*g.IPv4 {
		parts = append(parts, "IPv4 extra")
	}
	if g.Founded > 0 {
		parts = append(parts, fmt.Sprintf("since %d", g.Founded))
	}
	return cell(strings.Join(parts, ", "))
}

func score100(v *float64) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%.0f", *v)
}

// hourlyCell, ipChangeCell, kycCell and vpnCell are Red Atlas's answer, or else HosterGuide's, or else the one read
// on the hoster's site.
func (r Row) hourlyCell() string {
	if a := answer(r.Hourly); a != "" {
		return a
	}
	if r.Guide != nil && r.Guide.Hourly != nil {
		return yesNo(r.Guide.Hourly)
	}
	return r.Facts.siteHourly()
}

func (r Row) ipChangeCell() string {
	if a := answer(r.IPChange); a != "" {
		return a
	}
	if r.Guide != nil && r.Guide.IPChange != "" {
		return cell(r.Guide.IPChange)
	}
	return r.Facts.siteIPChange()
}

func (r Row) kycCell() string {
	if a := answer(r.KYC); a != "" {
		return a
	}
	return r.Facts.siteKYC()
}

func (r Row) vpnCell() string {
	if r.Guide != nil && r.Guide.VPNReady != nil {
		return yesNo(r.Guide.VPNReady)
	}
	return r.Facts.siteVPN()
}

func (r Row) trafficCell() string { return strings.ReplaceAll(r.trafficPolicy(), "_", " ") }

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
	site   func(*Site) bool
	russia bool
}{
	{"SBP", []string{"sbp"}, func(h Hoster) string { return answer(h.SBP) },
		func(s *Site) bool { return isTrue(s.Payment.SBP) }, true},
	{"RU card", []string{"mir", "card_rf", "cards_rf"}, func(h Hoster) string { return answer(h.CardRu) },
		func(s *Site) bool { return isTrue(s.Payment.CardRu) }, true},
	{"crypto", []string{"crypto", "usdt"}, func(h Hoster) string { return answer(h.Crypto) },
		func(s *Site) bool { return isTrue(s.Payment.Crypto) }, true},
	{"foreign card", []string{"card_intl", "visa_mc", "paypal"}, func(h Hoster) string { return answer(h.CardForeign) },
		func(s *Site) bool { return isTrue(s.Payment.Card) || isTrue(s.Payment.PayPal) }, false},
}

func isTrue(b *bool) bool { return b != nil && *b }

// ways are the ways to pay that Red Atlas, HosterGuide or the hoster's site name; known is whether any of them says
// anything about payment.
func (r Row) ways() (names []string, known bool) {
	site := r.Facts != nil && r.Facts.Payment != nil
	known = site || r.Guide != nil && len(r.Guide.Payment) > 0
	for _, way := range payWays {
		atlas := way.atlas(r.Hoster)
		known = known || atlas != ""
		if atlas != "" && atlas != "no" || site && way.site(r.Facts) ||
			r.Guide != nil && slices.ContainsFunc(way.guide, func(code string) bool { return slices.Contains(r.Guide.Payment, code) }) {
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

// price is the cheapest plan in rubles, Red Atlas's, or else HosterGuide's, or else the one read on the hoster's site.
func (r Row) price() *float64 {
	switch {
	case r.PriceRub != nil:
		return r.PriceRub
	case r.Guide != nil && r.Guide.MinPriceRub != nil:
		return r.Guide.MinPriceRub
	case r.Facts != nil && r.Facts.Price != nil:
		return r.Facts.Price.Rub
	}
	return nil
}

// priceCell is the cheapest plan in the hoster's currency, Red Atlas's or else the site's, and the price in rubles.
func (r Row) priceCell() string {
	var parts []string
	if r.Price != nil && r.Price.Amount > 0 {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("%g %s %s", r.Price.Amount, r.Price.Currency, r.Price.Plan)))
	} else if r.Facts != nil && r.Facts.Price != nil {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("%g %s %s", r.Facts.Price.Amount, r.Facts.Price.Currency, r.Facts.Price.Plan)))
	}
	if rub := r.price(); rub != nil {
		parts = append(parts, fmt.Sprintf("%.0f ₽", *rub))
	}
	return cell(strings.Join(parts, ", "))
}
