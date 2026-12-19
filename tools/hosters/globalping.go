package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"time"
)

// stPetersburgHomes are the probes every hoster is pinged from: two home networks in St Petersburg.
var stPetersburgHomes = []map[string]any{{"magic": "Saint Petersburg+eyeball-network", "limit": 2}}

// globalpingToken is the repository's GLOBALPING_TOKEN secret: Globalping counts an anonymous caller's 250 results an
// hour by address, and GitHub's runners share theirs with every other job, so without it a day's pings can be refused.
var globalpingToken = os.Getenv("GLOBALPING_TOKEN")

// errSilent is a measurement whose probes got no answer, which another address of the subnet may give.
var errSilent = errors.New("no probe got an answer")

// Ping is the round trip and loss from St Petersburg home networks to an open subnet of the hoster in the countries,
// the median over the probes that answered.
type Ping struct {
	Ms   float64 `json:"ms"`
	Loss float64 `json:"loss"`
}

// pingAll pings an open subnet of every hoster: the first measurement picks the probes and the rest reuse them by its
// ID, so every hoster is timed from the same networks.
func pingAll(ctx context.Context, rows []Row) {
	first := slices.IndexFunc(rows, func(r Row) bool { return len(r.open) > 0 })
	if first < 0 {
		return
	}
	var probes any = stPetersburgHomes
	measure := func(r *Row) string {
		p, id, err := pingSubnet(ctx, r.open[0], probes)
		if err != nil {
			log.Printf("%s: %v", r.Name, err)
		}
		r.Ping = p
		return id
	}
	if id := measure(&rows[first]); id != "" {
		probes = id
	}
	rest := rows[first+1:]
	each(len(rest), 4, func(i int) {
		if len(rest[i].open) > 0 {
			measure(&rest[i])
		}
	})
}

// ms and loss are nil where no probe answered.
func (p *Ping) ms() *float64 {
	if p == nil {
		return nil
	}
	return &p.Ms
}

func (p *Ping) loss() *float64 {
	if p == nil {
		return nil
	}
	return &p.Loss
}

func (p *Ping) String() string {
	switch {
	case p == nil:
		return "?"
	case p.Loss > 0:
		return fmt.Sprintf("%.0f ms, %.0f%% loss", p.Ms, p.Loss)
	default:
		return fmt.Sprintf("%.0f ms", p.Ms)
	}
}

// pingSubnet pings a subnet's gateway, .1, or .254 where no probe got an answer from .1; the ID is the last
// measurement made, whose probes a later one can reuse.
func pingSubnet(ctx context.Context, subnet string, probes any) (*Ping, string, error) {
	base := strings.TrimSuffix(subnet, ".0")
	p, id, err := ping(ctx, base+".1", probes)
	if errors.Is(err, errSilent) {
		p, id, err = ping(ctx, base+".254", probes)
	}
	return p, id, err
}

func ping(ctx context.Context, target string, probes any) (*Ping, string, error) {
	var created struct {
		ID string `json:"id"`
	}
	err := request{method: "POST", url: "https://api.globalping.io/v1/measurements", token: globalpingToken, body: map[string]any{
		"type": "ping", "target": target, "locations": probes,
		"measurementOptions": map[string]any{"packets": 10},
	}}.do(ctx, &created)
	if err != nil {
		return nil, "", err
	}
	var result struct {
		Status  string `json:"status"`
		Results []struct {
			Result struct {
				Stats struct {
					Avg  *float64 `json:"avg"`
					Loss float64  `json:"loss"`
				} `json:"stats"`
			} `json:"result"`
		} `json:"results"`
	}
	for result.Status == "" || result.Status == "in-progress" {
		select {
		case <-ctx.Done():
			return nil, created.ID, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := get(ctx, "https://api.globalping.io/v1/measurements/"+created.ID, &result); err != nil {
			return nil, created.ID, err
		}
	}
	var ms, loss []float64
	for _, r := range result.Results {
		if r.Result.Stats.Avg != nil {
			ms = append(ms, *r.Result.Stats.Avg)
			loss = append(loss, r.Result.Stats.Loss)
		}
	}
	if len(ms) == 0 {
		return nil, created.ID, fmt.Errorf("%s: %w", target, errSilent)
	}
	return &Ping{Ms: median(ms), Loss: median(loss)}, created.ID, nil
}

func median(v []float64) float64 {
	slices.Sort(v)
	return (v[(len(v)-1)/2] + v[len(v)/2]) / 2
}
