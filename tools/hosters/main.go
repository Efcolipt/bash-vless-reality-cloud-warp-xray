// Command hosters writes the table of hosters in the Netherlands and Germany for a VPN exit reached from Russia.
// Red Atlas measures which of a hoster's subnets open from Russian networks and whether a connection is cut after
// 16 KB; RIPEstat tells which subnets are in the countries and who carries them, the RIPE database where they are
// registered, Globalping the ping from St Petersburg home networks, PeeringDB the exchanges, Russia's register,
// Spamhaus DROP and FireHOL the blocks and abuse, HosterGuide and the hosters' own pages (facts.json) the terms. The
// hosters fit for an exit get a weighted score out of 100, the rest are listed with why not. Writes hosters.md and
// hosters.json into the given folder.
//
//	go run ./tools/hosters <folder>
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

var countries = []string{"NL", "DE"}

// Red Atlas judges a hoster by its share once it has measured at least judged subnets or half the network, and no
// fewer than minMeasured (atlas.redline.ac/method/); the table applies it to the subnets in the countries.
const (
	minMeasured = 5
	judged      = 20
)

// Row is Red Atlas's hoster with what was measured on its subnets in the countries that are not down: Measured is how
// many of the Subnets /24 the hoster announces there Red Atlas has a verdict on, Open the sum of their open shares,
// Closed how many Red Atlas does not find open from every Russian network, Blocked how many the Russian register holds
// and Both how many are both, Dropped whether Spamhaus lists any, Abused how many hold an address FireHOL saw abusing in
// 30 days, IXes the exchanges their networks have ports at, RPKI the verdict on the route of the first open one, Card
// what Red Atlas's card adds, Guide its HosterGuide entry, Facts what its own pages say where they were read; failed
// names the source of its subnets that did not answer. Any other nil field is a source that did not answer this run.
type Row struct {
	Hoster
	Score      float64       `json:"score,omitempty"`
	Page       string        `json:"page"`
	Open       float64       `json:"open"`
	Measured   int           `json:"measured"`
	Subnets    int           `json:"subnets"`
	Closed     int           `json:"closed"`
	Blocked    int           `json:"rkn_blocked"`
	Both       int           `json:"closed_and_blocked"`
	Dropped    bool          `json:"spamhaus"`
	Abused     int           `json:"abused"`
	IXes       *int          `json:"exchanges"`
	RPKI       string        `json:"rpki"`
	Card
	Guide      *Guide        `json:"hosterguide"`
	Facts      *Site         `json:"site_facts"`
	Upstreams  []int         `json:"upstreams"`
	Registered *Registration `json:"registered"`
	Ping       *Ping         `json:"ping"`
	open       []string
	failed     string
}

// unfit is why the hoster is not ranked, empty for one fit for an exit.
func (r Row) unfit() string {
	switch {
	case r.Page == "":
		return "not measured by Red Atlas"
	case r.failed != "":
		return r.failed + " did not answer"
	case r.Dropped:
		return "listed by Spamhaus DROP"
	case r.Cut.HasCut:
		return "cut after 16 KB"
	case r.Subnets == 0:
		return "MaxMind places none of its subnets in NL/DE"
	case r.Measured < minMeasured || r.Measured < judged && 2*r.Measured < r.Subnets:
		return fmt.Sprintf("measured %d of %d subnets in NL/DE, fewer than %d or half", r.Measured, r.Subnets, judged)
	default:
		return ""
	}
}

// clean is the share of the subnets both Red Atlas finds open from every Russian network and the register does not hold.
func (r Row) clean() float64 {
	return 1 - float64(r.Closed+r.Blocked-r.Both)/float64(r.Measured)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// openShare is the share of the subnets that open from Russia at the lower end of its 95 % Wilson interval, so a
// hoster measured on a few subnets ranks below one measured on many with the same share.
func (r Row) openShare() float64 {
	return wilson(r.Open/float64(r.Measured), float64(r.Measured))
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
	l, err := lists(ctx)
	if err != nil {
		log.Fatal(err)
	}
	// Without HosterGuide or PeeringDB their checks stay unknown for everyone.
	gs, err := guides(ctx)
	if err != nil {
		log.Print(err)
	}
	ix, err := exchanges(ctx)
	if err != nil {
		log.Print(err)
	}
	// facts.json is part of the build, so a file that does not parse is a bug.
	read, err := sites(ctx)
	if err != nil {
		log.Fatal(err)
	}
	// A copy: HosterGuide's entries are matched against every hoster Red Atlas lists.
	picked := slices.DeleteFunc(slices.Clone(all), func(h Hoster) bool { return !h.candidate() })
	rows := make([]Row, len(picked))
	each(len(picked), 8, func(i int) { rows[i] = describe(ctx, picked[i], l, ix) })
	for i := range rows {
		if g := slices.IndexFunc(gs, func(g Guide) bool { return g.of(rows[i].Hoster) }); g >= 0 {
			rows[i].Guide = &gs[g]
		}
		rows[i].Facts = read[rows[i].ID]
	}
	// HosterGuide's hosters in the countries that Red Atlas does not list are shown, unranked.
	for _, g := range gs {
		if !slices.ContainsFunc(all, g.of) && slices.ContainsFunc(g.Locations, inCountries) {
			rows = append(rows, Row{Hoster: Hoster{Name: g.Name, Site: g.Site, Countries: g.Locations}, Guide: &g})
		}
	}
	var fit, unfit []Row
	for _, r := range rows {
		if r.unfit() == "" {
			fit = append(fit, r)
		} else {
			unfit = append(unfit, r)
		}
	}
	pingAll(ctx, fit)
	score(fit)
	slices.SortFunc(unfit, func(a, b Row) int { return cmp.Compare(b.Open, a.Open) })
	movers, err := atlasMovers(ctx)
	if err != nil {
		log.Print(err)
	}
	// A run cut short leaves the last whole table the latest release.
	if ctx.Err() != nil {
		log.Fatal(ctx.Err())
	}
	if err := write(os.Args[1], fit, unfit, movers); err != nil {
		log.Fatal(err)
	}
}

// describe measures the hoster on its subnets in the countries: how many open from Russia, who carries them, and
// where three open ones are registered. A source down leaves the row unmeasured, and the table does not rank it; nor
// one with too few subnets there, about which nothing more is asked once that is known.
func describe(ctx context.Context, h Hoster, l Lists, ix Exchanges) Row {
	row := Row{Hoster: h, Page: "https://atlas.redline.ac" + h.URL}
	if c, err := atlasCard(ctx, h.ID); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.Card = c
	}
	subnets, err := atlasSubnets(ctx, h.ID)
	if err != nil {
		log.Printf("%s: %v", h.Name, err)
		row.failed = "Red Atlas's subnet list"
		return row
	}
	located, err := locatedIn(ctx, asns(subnets))
	if err != nil {
		log.Printf("%s: %v", h.Name, err)
		row.failed = "RIPEstat's location"
		return row
	}
	row.Subnets = slash24s(located)
	// A subnet down everywhere is a server down, not a block.
	subnets = slices.DeleteFunc(subnets, func(s Subnet) bool { return s.Status == "down" || !s.in(located) })
	row.Measured = len(subnets)
	row.Dropped = l.dropped(subnets)
	for _, s := range subnets {
		closed, blocked := s.Status != "open", l.blocked.holds(s)
		row.Closed += b2i(closed)
		row.Blocked += b2i(blocked)
		row.Both += b2i(closed && blocked)
		row.Abused += b2i(l.abuse.holds(s))
		row.Open += s.openShare()
		if s.Status == "open" && len(row.open) < 3 {
			row.open = append(row.open, s.Net)
		}
	}
	if row.Measured < minMeasured {
		return row
	}
	row.IXes = ix.at(asns(subnets))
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
	if verdict, err := rpki(ctx, row.open[0]); err != nil {
		log.Printf("%s: %v", h.Name, err)
	} else {
		row.RPKI = verdict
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

func write(folder string, fit, unfit []Row, movers *Movers) error {
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(map[string][]Row{"ranked": fit, "unfit": unfit}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(folder, "hosters.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(folder, "hosters.md"), []byte(markdown(fit, unfit, movers)), 0o644)
}
