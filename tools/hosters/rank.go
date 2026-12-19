package main

import (
	"cmp"
	"math"
	"slices"
)

// check is one measure of a hoster with its weight in the score; value is higher where better and nil where its source
// did not answer.
type check struct {
	weight float64
	value  func(Row) *float64
}

// checks weigh first whether the hoster's subnets open from Russia at all and stay open, then the round trip and
// loss; the rest share the remainder: where services place the users, the routing, the price and payment, and what
// HosterGuide's users and verdicts add.
var checks = []check{
	{20, func(r Row) *float64 { return value(r.openShare()) }},
	{10, func(r Row) *float64 { return value(r.clean()) }},
	{5, func(r Row) *float64 { return r.Stability }},
	{10, func(r Row) *float64 { return lower(r.Ping.ms()) }},
	{5, func(r Row) *float64 { return lower(r.Ping.loss()) }},
	{5, func(r Row) *float64 { return r.Trend7 }},
	{5, func(r Row) *float64 {
		switch {
		case r.Registered == nil:
			return nil
		case r.Registered.abroad():
			return value(1)
		default:
			return value(0)
		}
	}},
	{5, func(r Row) *float64 { return r.Registered.located() }},
	{5, func(r Row) *float64 {
		if r.Upstreams == nil {
			return nil
		}
		return value(float64(len(intoRussia(r.Upstreams))))
	}},
	{5, func(r Row) *float64 {
		return map[string]*float64{"valid": value(1), "unknown": value(0.5), "invalid": value(0)}[r.RPKI]
	}},
	{5, func(r Row) *float64 { return lower(r.price()) }},
	{5, func(r Row) *float64 { return r.payable() }},
	{5, func(r Row) *float64 { return r.Guide.vpnReady() }},
	{5, func(r Row) *float64 { return r.Guide.reviews() }},
	{5, func(r Row) *float64 { return r.Guide.traffic() }},
}

// wilson is the lower end of the 95 % interval of a share measured n times, so a few measures weigh less than many.
func wilson(p, n float64) float64 {
	const z = 1.96
	return (p + z*z/(2*n) - z*math.Sqrt(p*(1-p)/n+z*z/(4*n*n))) / (1 + z*z/n)
}

func value(v float64) *float64 { return &v }

// lower turns a value where lower is better into one where higher is.
func lower(v *float64) *float64 {
	if v == nil {
		return nil
	}
	return value(-*v)
}

// score sets every row's score out of 100: each check spreads the day's rows from its worst value to its best, an
// unknown one counting as the worst, and adds its weight's share; then it sorts the rows by it.
func score(rows []Row) {
	total := 0.0
	for _, c := range checks {
		total += c.weight
	}
	values := make([]*float64, len(rows))
	for _, c := range checks {
		worst, best := math.Inf(1), math.Inf(-1)
		for i, r := range rows {
			if values[i] = c.value(r); values[i] != nil {
				worst, best = min(worst, *values[i]), max(best, *values[i])
			}
		}
		for i, v := range values {
			if v == nil {
				continue
			}
			spread := 1.0
			if best > worst {
				spread = (*v - worst) / (best - worst)
			}
			rows[i].Score += 100 * c.weight / total * spread
		}
	}
	slices.SortFunc(rows, func(a, b Row) int { return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(a.Name, b.Name)) })
}
