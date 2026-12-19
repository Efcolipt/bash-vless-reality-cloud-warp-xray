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

Built %s UTC from [Red Atlas](https://atlas.redline.ac), RIPE and [Globalping](https://globalping.io), on each hoster's
subnets that MaxMind places in the Netherlands or Germany. Only hosters measured there on at least five subnets with no
16 KB cut on any network Red Atlas tried, ranked by their average **Place** over six checks of equal weight: the share
of those subnets that **Open** from Russia (at the lower end of its 95 %% interval, so a few subnets weigh less), Red
Atlas's **7 days** trend for the hoster, **Ping** and loss from two St Petersburg home networks to an open subnet (the
same probes for every hoster), the transits into Russia among the **Upstreams**, and whether three open subnets are
**Registered** abroad, not leased and not seized (Google and other services place users by it). The price breaks
ties. **?** is a source that did not answer this run, which takes the last place in its check.

`, time.Now().UTC().Format("2006-01-02 15:04"))
	var changed []string
	for _, m := range movers.Worse {
		changed = append(changed, fmt.Sprintf("%s −%d", m.Name, m.Worse))
	}
	for _, m := range movers.Better {
		changed = append(changed, fmt.Sprintf("%s +%d", m.Name, m.Better))
	}
	fmt.Fprintf(&b, "Subnets that changed in a day: %s.\n\n", strings.Join(changed, ", "))
	b.WriteString("| Place | Hoster | Countries | Open | 7 days | Ping | Upstreams | Registered | Flags | Price, ₽/mo | SBP | Crypto | RU card | KYC | IP change |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %.1f | [%s](%s) | %s | %d of %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Place, r.Name, r.Page, strings.Join(r.Countries, ", "), r.Open, r.Measured, percent(r.Trend7), r.Ping,
			upstreamCell(r.Upstreams), r.Registered.cell(), r.Registered.flags(), number(r.PriceRub), answer(r.SBP),
			answer(r.Crypto), answer(r.CardRu), answer(r.KYC), answer(r.IPChange))
	}
	return b.String()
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
