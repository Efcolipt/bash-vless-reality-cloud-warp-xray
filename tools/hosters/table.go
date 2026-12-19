package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func markdown(fit, unfit []Row, movers Movers) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# VPN exit hosters in the Netherlands and Germany

Built %s UTC from [Red Atlas](https://atlas.redline.ac) (its RIPE Atlas, Globalping and mobile probes in Russia),
RIPEstat, the RIPE database, [Globalping](https://globalping.io), Russia's register of blocked addresses as
[antifilter.download](https://antifilter.download) sums it up and [Spamhaus DROP](https://www.spamhaus.org/drop/): every
hoster Red Atlas lists abroad in the Netherlands or Germany, judged on its subnets that MaxMind places there and that
are not down everywhere. **Ranked** are the ones measured there on at least five subnets, with no 16 KB cut on any
network Red Atlas tried and nothing on Spamhaus DROP, by a **Score** out of 100 where each check spreads the day's
hosters from its worst value to its best, an unknown value counting as the worst:

- 25: **Open**, the share of live addresses in those subnets that open from Russia, a subnet that only some Russian
  networks open counting by their share, at the lower end of its 95 %% interval so a few subnets weigh less;
- 15: the share of those subnets the Russian register does not hold (**RKN**);
- 10: **Ping** and 5: loss from two St Petersburg home networks to an open subnet, the same probes for every hoster;
- 10: Red Atlas's **7 days** trend for the hoster;
- 10: three open subnets **Registered** abroad, not leased and not seized;
- 5: the **Geofeed** Google reads placing the first of them in the Netherlands or Germany (none counts half);
- 5: the transits into Russia among the **Upstreams**;
- 5: **RPKI** valid for the route that carries it (unknown counts half);
- 5: the **Price** of the cheapest plan, and 5: the ways to pay from Russia (SBP, Russian card, crypto).

**Mobile** is Red Atlas's 16 KB test per mobile operator: addresses cut of those tried. Payment, hourly billing, KYC
and IP change are as Red Atlas found them, empty where it found nothing. **?** is a source that did not answer this run.

`, time.Now().UTC().Format("2006-01-02 15:04"))
	var changed []string
	for _, m := range movers.Worse {
		changed = append(changed, fmt.Sprintf("%s −%d", m.Name, m.Worse))
	}
	for _, m := range movers.Better {
		changed = append(changed, fmt.Sprintf("%s +%d", m.Name, m.Better))
	}
	fmt.Fprintf(&b, "Subnets that changed in a day: %s.\n\n## Ranked\n\n", strings.Join(changed, ", "))
	b.WriteString("| Score | Hoster | Countries | Open | RKN | 7 days | Ping | Mobile | Upstreams | Registered | Geofeed | RPKI | Flags | Price | Payment | Hourly | KYC | IP change |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range fit {
		fmt.Fprintf(&b, "| %.0f | %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Score, r.link(), strings.Join(r.Countries, ", "), r.openCell(), r.Blocked, percent(r.Trend7), r.Ping,
			r.Cut.cell(), upstreamCell(r.Upstreams), r.Registered.cell(), r.Registered.geofeedCell(), cmp.Or(r.RPKI, "?"),
			r.Registered.flags(), r.priceCell(), r.payments(), answer(r.Hourly), answer(r.KYC), answer(r.IPChange))
	}
	b.WriteString("\n## Not ranked\n\n| Hoster | Countries | Why | Open | RKN | Mobile | Price | Payment |\n|---|---|---|---|---|---|---|---|\n")
	for _, r := range unfit {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s | %s | %s |\n", r.link(), strings.Join(r.Countries, ", "),
			r.unfit(), r.openCell(), r.Blocked, r.Cut.cell(), r.priceCell(), r.payments())
	}
	return b.String()
}

// openCell is the share of live addresses that open from Russia, of how many subnets.
func (r Row) openCell() string {
	if r.Measured == 0 {
		return "0 subnets"
	}
	return fmt.Sprintf("%.0f%% of %d", 100*r.Open/float64(r.Measured), r.Measured)
}

// link is the hoster's name to its site, with its Red Atlas page.
func (r Row) link() string {
	if r.Site == "" {
		return fmt.Sprintf("%s · [atlas](%s)", cell(r.Name), r.Page)
	}
	return fmt.Sprintf("[%s](%s) · [atlas](%s)", cell(r.Name), r.Site, r.Page)
}

// cell keeps a value from breaking the table's row.
func cell(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ").Replace(s)
}

func percent(v *float64) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%.1f%%", *v)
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
		return cell(fmt.Sprint(v))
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
