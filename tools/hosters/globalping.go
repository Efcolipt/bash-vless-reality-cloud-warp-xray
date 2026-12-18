package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// Ping is the round trip from Russian home networks to a hoster's subnet, the median over the probes that answered.
type Ping struct {
	Ms   float64 `json:"ms"`
	Loss float64 `json:"loss"`
}

// pingFromRussia pings the first address of an open subnet from Russian home networks through Globalping. A gateway
// that drops pings gives no answer, which the table shows as unknown.
func pingFromRussia(ctx context.Context, subnet string) (*Ping, error) {
	target := strings.TrimSuffix(subnet, ".0") + ".1"
	var created struct {
		ID string `json:"id"`
	}
	err := request{method: "POST", url: "https://api.globalping.io/v1/measurements", body: map[string]any{
		"type": "ping", "target": target,
		"locations":          []map[string]any{{"magic": "RU+eyeball-network", "limit": 6}},
		"measurementOptions": map[string]any{"packets": 3},
	}}.do(ctx, &created)
	if err != nil {
		return nil, err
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
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := getJSON(ctx, "https://api.globalping.io/v1/measurements/"+created.ID, &result); err != nil {
			return nil, err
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
		return nil, errors.New(target + ": no probe got an answer")
	}
	slices.Sort(ms)
	slices.Sort(loss)
	return &Ping{Ms: ms[len(ms)/2], Loss: loss[len(loss)/2]}, nil
}
