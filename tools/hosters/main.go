// Command hosters writes the table of hosters in the Netherlands and Germany for a VPN exit reached from Russia.
// Red Atlas measures how many of a hoster's subnets open from Russian networks, whether a connection is cut after
// 16 KB, the price and the payment; RIPEstat and the RIPE database tell who carries the hoster's network and where its
// subnets are registered. Writes hosters.md and hosters.json into the given folder.
//
//	go run ./tools/hosters <folder>
package main

import (
	"cmp"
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
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i, h := range picked {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			rows[i] = describe(ctx, h)
		}()
	}
	wg.Wait()
	slices.SortFunc(rows, func(a, b Row) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(price(a), price(b)))
	})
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
	if asns, err := atlasASNs(ctx, h.ID); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else if up, err := upstreams(ctx, asns); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.Upstreams = up
	}
	if nets, err := atlasOpenSubnets(ctx, h.ID, 3); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else if reg, err := registration(ctx, nets); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.Registered = &reg
	}
	return row
}

// price sorts hosters without a known price last.
func price(r Row) float64 {
	if r.PriceRub == nil {
		return 1e9
	}
	return *r.PriceRub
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
