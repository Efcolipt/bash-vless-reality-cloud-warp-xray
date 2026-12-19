package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func markdown(fit, unfit []Row, movers *Movers) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# VPN exit hosters in the Netherlands and Germany

Built %s UTC. Every hoster [Red Atlas](https://atlas.redline.ac) or [HosterGuide](https://github.com/TelegaVPN/hosterguide-bench)
lists in the Netherlands or Germany, judged on its subnets that MaxMind places there and that are not down everywhere,
from: Red Atlas (TLS and SSH handshakes to live addresses of every /24 from RIPE Atlas and Globalping probes in Russia,
its 16 KB cut test from mobile points, 30 days of history), HosterGuide (reviews, VPN verdict, unlock and hardware
scores, traffic policy, payment, price, promo codes), RIPEstat (location, BGP neighbours, RPKI), the RIPE database
(registration, leased or seized ranges, geofeeds), [Globalping](https://globalping.io) (ping and loss from St Petersburg
home networks), [PeeringDB](https://www.peeringdb.com) (internet exchanges), Russia's register of blocked addresses as
[antifilter.download](https://antifilter.download) sums it up, [Spamhaus DROP](https://www.spamhaus.org/drop/) and
[FireHOL](https://iplists.firehol.org)'s abusers of the last 30 days; and for the terms neither Red Atlas nor HosterGuide
knows, what tools/hosters/facts.json read on the hoster's own pages, each with its page and day, prices in rubles at the
Bank of Russia's rate.

**Ranked** are the hosters Red Atlas measured there on at least 20 subnets or half of them, and no fewer than five (its
own rule for a share), with no 16 KB cut on any network it tried and nothing on Spamhaus DROP. Their **Score** out of 100
spreads the day's hosters from the worst to the best value of each check, an unknown value counting as the worst:

- opening from Russia, 36: 18 **Open**, the share of live addresses that open, a subnet that only some Russian
  networks open counting by their share, at the lower end of its 95 %% interval so a few subnets weigh less; 9 the
  share of subnets clean by both sources of blocks, Red Atlas's measure and the register (**Blocks**: closed by
  measure, in the register, both); 5 **Stability**, the hoster's worst day in Red Atlas's last 30; 4 its **7 days** trend;
- the path from Russia, 16: 8 **Ping** and 4 loss from two St Petersburg home networks, the same probes for every
  hoster; 4 the internet exchanges its networks are at (**IX**);
- how services see the addresses, 20: 5 open subnets **Registered** abroad, not leased and not seized; 5 the share of
  MaxMind, the registration and the **Geofeed** that place them in the two countries; 5 the share of subnets without an
  address FireHOL saw abusing (**Abuse**); 5 HosterGuide's score for unlocking services (**Unlock**), only where its
  benchmark ran on the hoster's servers;
- routing, 6: 3 the transits into Russia among the **Upstreams**; 3 **RPKI** valid (unknown counts half);
- terms and users, 22: 5 the **Price**; 7 the **Traffic** policy, from no limit to a hard cap; 3 the ways to pay from
  Russia; 2 HosterGuide's **Hardware** score where benchmarked; 5 its users' **Reviews** (the lower end of the interval
  again). Each term comes from Red Atlas, else HosterGuide, else the hoster's own pages. **VPN ok** is HosterGuide's
  editors' word or the hoster's terms, shown and not scored.

**Open** of a hoster none of whose subnets MaxMind places in the two countries is its whole network's share, as Red
Atlas gives it.

**Mobile** is Red Atlas's 16 KB test per mobile operator, addresses cut of those tried, and the day of the last test.
**?** is a source that did not answer this run.

`, time.Now().UTC().Format("2006-01-02 15:04"))
	changed := "?"
	if movers != nil {
		var names []string
		for _, m := range movers.Worse {
			names = append(names, fmt.Sprintf("%s −%d", m.Name, m.Worse))
		}
		for _, m := range movers.Better {
			names = append(names, fmt.Sprintf("%s +%d", m.Name, m.Better))
		}
		changed = cmp.Or(strings.Join(names, ", "), "none")
	}
	fmt.Fprintf(&b, "Subnets that changed in a day: %s.\n\n## Ranked: measures\n\n", changed)
	b.WriteString("| Score | Hoster | Cities | Open | Blocks | Stability | 7 days | Ping | IX | Mobile | Abuse | Upstreams | Registered | Geofeed | RPKI | Flags |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range fit {
		fmt.Fprintf(&b, "| %.0f | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d | %s | %s | %s | %s | %s |\n",
			r.Score, r.link(), r.places(), r.openCell(), r.blocksCell(), share(r.Stability), percent(r.Trend7), r.Ping,
			count(r.IXes), r.Cut.cell(), r.Abused, upstreamCell(r.Upstreams), r.Registered.cell(),
			r.Registered.geofeedCell(), cmp.Or(r.RPKI, "?"), r.Registered.flags())
	}
	b.WriteString("\n## Ranked: terms\n\n| Score | Hoster | Price | Terms | Payment | Traffic | VPN ok | Unlock | Hardware | Reviews | Hourly | KYC | IP change |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range fit {
		fmt.Fprintf(&b, "| %.0f | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Score, r.link(), r.priceCell(), r.Guide.termsCell(), r.payments(), r.trafficCell(), r.vpnCell(),
			score100(r.Guide.unlock()), score100(r.Guide.hardware()), r.Guide.reviewsCell(), r.hourlyCell(),
			r.kycCell(), r.ipChangeCell())
	}
	b.WriteString("\n## Not ranked\n\n| Hoster | Countries | Why | Open | Blocks | Mobile | Price | Terms | Payment | Reviews |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range unfit {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", r.link(),
			strings.Join(r.Countries, ", "), r.unfit(), r.openCell(), r.blocksCell(), r.Cut.cell(), r.priceCell(),
			r.Guide.termsCell(), r.payments(), r.Guide.reviewsCell())
	}
	return b.String()
}

// places are the cities in the countries, or the countries where the hoster names no city.
func (r Row) places() string {
	if len(r.Cities) == 0 {
		return strings.Join(r.Countries, ", ")
	}
	return cell(strings.Join(r.Cities, ", "))
}

func count(n *int) string {
	if n == nil {
		return "?"
	}
	return fmt.Sprint(*n)
}

// openCell is the share of live addresses that open from Russia, of how many subnets measured of how many there.
func (r Row) openCell() string {
	switch {
	case r.failed != "":
		return "?"
	case r.Measured > 0:
		return fmt.Sprintf("%.0f%% of %d (of %d)", 100*r.Open/float64(r.Measured), r.Measured, r.Subnets)
	case r.Page != "":
		// None of its subnets is in the countries: the whole network's share, as Red Atlas gives it.
		return fmt.Sprintf("network %.0f%%", r.OpenPct)
	}
	return ""
}

// blocksCell is how many subnets are closed by measure, in the register, and both.
func (r Row) blocksCell() string {
	switch {
	case r.failed != "":
		return "?"
	case r.Measured == 0:
		return ""
	}
	return fmt.Sprintf("%d / %d / %d", r.Closed, r.Blocked, r.Both)
}

// link is the hoster's name to its site, with its Red Atlas page.
func (r Row) link() string {
	name := cell(r.Name)
	if r.Site != "" {
		name = fmt.Sprintf("[%s](%s)", name, r.Site)
	}
	if r.Page == "" {
		return name
	}
	return fmt.Sprintf("%s · [atlas](%s)", name, r.Page)
}

// cell keeps a value from breaking the table's row.
func cell(s string) string {
	return strings.NewReplacer("|", "/", "\n", " ").Replace(s)
}

// share is a share as a percentage.
func share(v *float64) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%.0f%%", 100**v)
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
