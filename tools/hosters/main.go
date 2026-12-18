// Command hosters writes the table of hosters in the Netherlands and Germany for a VPN exit reached from Russia.
// Red Atlas measures how many of a hoster's subnets open from Russian networks, whether a connection is cut after
// 16 KB, the price and the payment; RIPEstat and the RIPE database tell who carries the hoster's network and where its
// subnets are registered; Globalping pings an open subnet from St Petersburg home networks. The hosters are ranked by
// their average place over these checks. Writes hosters.md and hosters.json into the given folder.
//
//	go run ./tools/hosters <folder>
package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

var countries = []string{"NL", "DE"}

// Row is one hoster in the table; a nil field is a source that did not answer this run.
type Row struct {
	Place      float64         `json:"place"`
	Name       string          `json:"name"`
	Page       string          `json:"page"`
	Countries  []string        `json:"countries"`
	OpenPct    float64         `json:"open_pct"`
	Measured   int             `json:"measured"`
	Score      float64         `json:"score"`
	Trend7     *float64        `json:"trend7"`
	PriceRub   *float64        `json:"price_rub"`
	SBP        json.RawMessage `json:"sbp"`
	Crypto     json.RawMessage `json:"crypto"`
	CardRu     json.RawMessage `json:"card_ru"`
	KYC        json.RawMessage `json:"kyc"`
	IPChange   json.RawMessage `json:"ip_change"`
	Upstreams  []int           `json:"upstreams"`
	Registered *Registration   `json:"registered"`
	Ping       *Ping           `json:"ping"`
	open       []string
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
	// Abroad in one of the countries, enough subnets to judge, and no 16 KB cut on any network Red Atlas tried.
	var picked []Hoster
	for _, h := range all {
		if h.Abroad && h.Measured >= 5 && !h.Cut.HasCut && slices.ContainsFunc(h.Countries, func(c string) bool {
			return slices.Contains(countries, c)
		}) {
			picked = append(picked, h)
		}
	}
	rows := make([]Row, len(picked))
	each(len(picked), 8, func(i int) { rows[i] = describe(ctx, picked[i]) })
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

// describe adds to Red Atlas's row who carries the hoster and where three of its open subnets are registered.
func describe(ctx context.Context, h Hoster) Row {
	row := Row{
		Name: h.Name, Page: "https://atlas.redline.ac" + h.URL, Countries: h.Countries, OpenPct: h.OpenPct,
		Measured: h.Measured, Score: h.Score, Trend7: h.Trend7, PriceRub: h.PriceRub, SBP: h.SBP, Crypto: h.Crypto,
		CardRu: h.CardRu, KYC: h.KYC, IPChange: h.IPChange,
	}
	subnets, err := atlasSubnets(ctx, h.ID)
	if err != nil {
		log.Printf("%s: %v", h.Name, err)
		return row
	}
	row.open = subnets.Open
	if up, err := upstreams(ctx, subnets.ASNs); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.Upstreams = up
	}
	if reg, err := registration(ctx, subnets.Open); err != nil {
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
