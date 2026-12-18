package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func markdown(rows []Row, movers Movers) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# VPN exit hosters in the Netherlands and Germany

Built %s UTC from [Red Atlas](https://atlas.redline.ac), RIPE and [Globalping](https://globalping.io). Only hosters
measured on at least five subnets with no 16 KB cut on any network tried, ranked by their average **Place** over six
checks of equal weight: Red Atlas's **Score** for how their subnets open from Russia, its **7 days** trend, **Ping**
and loss from two St Petersburg home networks to an open subnet (the same probes for every hoster), the transits into
Russia among the **Upstreams**, and whether the open subnets are **Registered** abroad, not leased and not seized
(Google and other services place users by it). The price breaks ties. **?** is a source that did not answer this run,
which takes the last place in its check.

`, time.Now().UTC().Format("2006-01-02 15:04"))
	var changed []string
	for _, m := range movers.Worse {
		changed = append(changed, fmt.Sprintf("%s −%d", m.Name, m.Worse))
	}
	for _, m := range movers.Better {
		changed = append(changed, fmt.Sprintf("%s +%d", m.Name, m.Better))
	}
	fmt.Fprintf(&b, "Subnets that changed in a day: %s.\n\n", strings.Join(changed, ", "))
	b.WriteString("| Place | Hoster | Countries | Score | Open | Measured | 7 days | Ping | Upstreams | Registered | Flags | Price, ₽/mo | SBP | Crypto | RU card | KYC | IP change |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %.1f | [%s](%s) | %s | %.0f | %.1f%% | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Place, r.Name, r.Page, strings.Join(r.Countries, ", "), r.Score, r.OpenPct, r.Measured, percent(r.Trend7),
			pingCell(r.Ping), upstreamCell(r.Upstreams), registeredCell(r.Registered), flags(r.Registered),
			number(r.PriceRub), answer(r.SBP), answer(r.Crypto), answer(r.CardRu), answer(r.KYC), answer(r.IPChange))
	}
	return b.String()
}

func pingCell(p *Ping) string {
	switch {
	case p == nil:
		return "?"
	case p.Loss > 0:
		return fmt.Sprintf("%.0f ms, %.0f%% loss", p.Ms, p.Loss)
	default:
		return fmt.Sprintf("%.0f ms", p.Ms)
	}
}

func percent(v *float64) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%.1f%%", *v)
}

func number(v *float64) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%.0f", *v)
}

// answer renders Red Atlas's true, false, null or a note in words.
func answer(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil || v == nil {
		return ""
	}
	switch v := v.(type) {
	case bool:
		if v {
			return "yes"
		}
		return "no"
	default:
		return strings.ReplaceAll(fmt.Sprint(v), "|", "/")
	}
}

func upstreamCell(up []int) string {
	if up == nil {
		return "?"
	}
	named := intoRussia(up)
	if len(named) == 0 {
		return fmt.Sprint(len(up))
	}
	return fmt.Sprintf("%d (%s)", len(up), strings.Join(named, ", "))
}

func registeredCell(reg *Registration) string {
	if reg == nil {
		return "?"
	}
	return strings.Join(reg.Countries, ", ")
}

func flags(reg *Registration) string {
	if reg == nil {
		return ""
	}
	var f []string
	if reg.Leased {
		f = append(f, "leased IPs")
	}
	if reg.Seized {
		f = append(f, "SEIZED")
	}
	return strings.Join(f, ", ")
}
