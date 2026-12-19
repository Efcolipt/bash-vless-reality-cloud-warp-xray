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

// checks weigh first whether the hoster's subnets open from Russia at all, then what decides how an exit lives and
// feels: the register, the round trip and loss, the trend, how services place its users; last the routing details and
// what it costs.
var checks = []check{
	{25, func(r Row) *float64 { return value(r.openShare()) }},
	{15, func(r Row) *float64 { return value(1 - float64(r.Blocked)/float64(r.Measured)) }},
	{10, func(r Row) *float64 { return lower(r.Ping.ms()) }},
	{5, func(r Row) *float64 { return lower(r.Ping.loss()) }},
	{10, func(r Row) *float64 { return r.Trend7 }},
	{10, func(r Row) *float64 {
		switch {
		case r.Registered == nil:
			return nil
		case r.Registered.abroad():
			return value(1)
		default:
			return value(0)
		}
	}},
	{5, func(r Row) *float64 { return r.Registered.placed() }},
	{5, func(r Row) *float64 {
		if r.Upstreams == nil {
			return nil
		}
		return value(float64(len(intoRussia(r.Upstreams))))
	}},
	{5, func(r Row) *float64 {
		return map[string]*float64{"valid": value(1), "unknown": value(0.5), "invalid": value(0)}[r.RPKI]
	}},
	{5, func(r Row) *float64 { return lower(r.PriceRub) }},
	{5, func(r Row) *float64 { return r.payable() }},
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
