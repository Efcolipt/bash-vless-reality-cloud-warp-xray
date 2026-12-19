// Command hosters writes the table of hosters in the Netherlands and Germany for a VPN exit reached from Russia.
// Red Atlas measures which of a hoster's subnets open from Russian networks, whether a connection is cut after 16 KB,
// the price and the payment; RIPEstat tells which subnets are in the countries and who carries them, the RIPE database
// where they are registered; Globalping pings an open one from St Petersburg home networks. The hosters are ranked by
// their average place over these checks. Writes hosters.md and hosters.json into the given folder.
//
//	go run ./tools/hosters <folder>
package main

import (
	"context"
	"encoding/json"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

var countries = []string{"NL", "DE"}

// minMeasured is how many of a hoster's subnets in the countries need a verdict from Red Atlas to judge the hoster.
const minMeasured = 5

// Row is Red Atlas's hoster with what was measured on its subnets in the countries: Measured is how many Red Atlas has
// a verdict on and Open how many of them open from Russia. A nil field is a source that did not answer this run.
type Row struct {
	Hoster
	Place      float64       `json:"place"`
	Page       string        `json:"page"`
	Open       int           `json:"open"`
	Measured   int           `json:"measured"`
	Upstreams  []int         `json:"upstreams"`
	Registered *Registration `json:"registered"`
	Ping       *Ping         `json:"ping"`
	open       []string
}

// openShare is the share of the subnets that open from Russia at the lower end of its 95 % Wilson interval, so a
// hoster measured on a few subnets ranks below one measured on many with the same share.
func (r Row) openShare() float64 {
	const z = 1.96
	n := float64(r.Measured)
	p := float64(r.Open) / n
	return (p + z*z/(2*n) - z*math.Sqrt(p*(1-p)/n+z*z/(4*n*n))) / (1 + z*z/n)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("hosters: ")
	if len(os.Args) != 2 {
		log.Fatal("usage: hosters <folder>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	all, err := atlasHosters(ctx)
	if err != nil {
		log.Fatal(err)
	}
	picked := slices.DeleteFunc(all, func(h Hoster) bool { return !h.candidate() })
	rows := make([]Row, len(picked))
	each(len(picked), 8, func(i int) { rows[i] = describe(ctx, picked[i]) })
	rows = slices.DeleteFunc(rows, func(r Row) bool { return r.Measured < minMeasured })
	pingAll(ctx, rows)
	rank(rows)
	movers, err := atlasMovers(ctx)
	if err != nil {
		log.Print(err)
	}
	if err := write(os.Args[1], rows, movers); err != nil {
		log.Fatal(err)
	}
}

// describe measures the hoster on its subnets in the countries: how many open from Russia, who carries them, and
// where three open ones are registered. A source down leaves the row unmeasured, and the table drops it. It drops a
// hoster with too few subnets too, so nothing more is asked about one once that is known.
func describe(ctx context.Context, h Hoster) Row {
	row := Row{Hoster: h, Page: "https://atlas.redline.ac" + h.URL}
	subnets, err := atlasSubnets(ctx, h.ID)
	if err != nil {
		log.Printf("%s: %v", h.Name, err)
		return row
	}
	if len(subnets) < minMeasured {
		return row
	}
	located, err := locatedIn(ctx, asns(subnets), countries)
	if err != nil {
		log.Printf("%s: %v", h.Name, err)
		return row
	}
	subnets = slices.DeleteFunc(subnets, func(s Subnet) bool { return !s.in(located) })
	row.Measured = len(subnets)
	if row.Measured < minMeasured {
		return row
	}
	for _, s := range subnets {
		if s.Status == "open" {
			row.Open++
			if len(row.open) < 3 {
				row.open = append(row.open, s.Net)
			}
		}
	}
	if up, err := upstreams(ctx, asns(subnets)); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.Upstreams = up
	}
	// No open subnet leaves the registration unknown: an empty one would pass for abroad.
	if len(row.open) == 0 {
		return row
	}
	if reg, err := registration(ctx, row.open); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.Registered = &reg
	}
	return row
}

// each runs f for 0..n-1 with at most limit at a time.
func each(n, limit int, f func(int)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, limit)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			f(i)
		}()
	}
	wg.Wait()
}

func write(folder string, rows []Row, movers Movers) error {
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(folder, "hosters.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(folder, "hosters.md"), []byte(markdown(rows, movers)), 0o644)
}
