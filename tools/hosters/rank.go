package main

import (
	"cmp"
	"slices"
)

// measure is one check of a hoster, the higher the better; unknown where its source did not answer this run.
type measure struct {
	value float64
	known bool
}

// compare puts the better measure first and the unknown last.
func (a measure) compare(b measure) int {
	if a.known != b.known {
		if a.known {
			return -1
		}
		return 1
	}
	return cmp.Compare(b.value, a.value)
}

func known(v *float64, sign float64) measure {
	if v == nil {
		return measure{}
	}
	return measure{sign * *v, true}
}

// checks are what the table ranks by, equal in weight: Red Atlas's score of how a hoster's subnets open from Russia, its
// 7-day trend, the round trip and loss from St Petersburg home networks, how many transits with routes into Russia
// carry the hoster, and whether its subnets are registered abroad.
var checks = []func(Row) measure{
	func(r Row) measure { return measure{r.Score, true} },
	func(r Row) measure { return known(r.Trend7, 1) },
	func(r Row) measure {
		if r.Ping == nil {
			return measure{}
		}
		return measure{-r.Ping.Ms, true}
	},
	func(r Row) measure {
		if r.Ping == nil {
			return measure{}
		}
		return measure{-r.Ping.Loss, true}
	},
	func(r Row) measure { return measure{float64(len(intoRussia(r.Upstreams))), r.Upstreams != nil} },
	func(r Row) measure {
		if r.Registered == nil || !r.Registered.abroad() {
			return measure{0, r.Registered != nil}
		}
		return measure{1, true}
	},
}

// rank sets every row's place, its average over the checks, where tied rows share their places and the unknown take
// the last ones, and sorts the rows by it, the cheaper first on a tie.
func rank(rows []Row) {
	order := make([]int, len(rows))
	measures := make([]measure, len(rows))
	for _, check := range checks {
		for i, r := range rows {
			order[i], measures[i] = i, check(r)
		}
		slices.SortFunc(order, func(a, b int) int { return measures[a].compare(measures[b]) })
		for start := 0; start < len(order); {
			end := start + 1
			for end < len(order) && measures[order[start]].compare(measures[order[end]]) == 0 {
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
		return cmp.Or(cmp.Compare(a.Place, b.Place), known(a.PriceRub, -1).compare(known(b.PriceRub, -1)))
	})
}
