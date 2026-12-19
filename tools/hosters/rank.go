package main

import (
	"cmp"
	"slices"
)

// checks are what the table ranks by, equal in weight, each a value where higher is better and nil where its source
// did not answer: how the hoster's subnets in the countries open from Russia, Red Atlas's 7-day trend, the round trip
// and loss from St Petersburg home networks, how many transits into Russia carry the hoster, and whether its open
// subnets are registered abroad.
var checks = []func(Row) *float64{
	func(r Row) *float64 { return value(r.openShare()) },
	func(r Row) *float64 { return r.Trend7 },
	func(r Row) *float64 { return lower(r.Ping.ms()) },
	func(r Row) *float64 { return lower(r.Ping.loss()) },
	func(r Row) *float64 {
		if r.Upstreams == nil {
			return nil
		}
		return value(float64(len(intoRussia(r.Upstreams))))
	},
	func(r Row) *float64 {
		switch {
		case r.Registered == nil:
			return nil
		case r.Registered.abroad():
			return value(1)
		default:
			return value(0)
		}
	},
}

func value(v float64) *float64 { return &v }

// lower turns a value where lower is better into one where higher is.
func lower(v *float64) *float64 {
	if v == nil {
		return nil
	}
	return value(-*v)
}

// better puts the higher value first and the unknown last.
func better(a, b *float64) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	return cmp.Compare(*b, *a)
}

// rank sets every row's place, its average over the checks, where tied rows share their places and the unknown take
// the last ones, and sorts the rows by it, the cheaper first on a tie.
func rank(rows []Row) {
	order := make([]int, len(rows))
	values := make([]*float64, len(rows))
	for _, check := range checks {
		for i, r := range rows {
			order[i], values[i] = i, check(r)
		}
		slices.SortFunc(order, func(a, b int) int { return better(values[a], values[b]) })
		for start := 0; start < len(order); {
			end := start + 1
			for end < len(order) && better(values[order[start]], values[order[end]]) == 0 {
				end++
			}
			// The tie holds places start+1 to end.
			for _, i := range order[start:end] {
				rows[i].Place += float64(start+1+end) / 2 / float64(len(checks))
			}
			start = end
		}
	}
	slices.SortFunc(rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.Place, b.Place), better(lower(a.PriceRub), lower(b.PriceRub)))
	})
}
