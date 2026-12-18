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

Built %s UTC from [Red Atlas](https://atlas.redline.ac) and RIPE. Only hosters measured on at least five subnets with
no 16 KB cut on any network tried. **Open** is the share of subnets that open from Russia; **Upstreams** counts the
networks that carry the hoster, naming those with routes into Russia; **Registered** is where three open subnets are
registered, which is where Google places users; **Ping from RU** is the median round trip and loss from six Russian
home networks to an open subnet of the %d best hosters; **?** is a source that did not answer this run.

`, pinged, time.Now().UTC().Format("2006-01-02 15:04"))
	var changed []string
	for _, m := range movers.Worse {
		changed = append(changed, fmt.Sprintf("%s −%d", m.Name, m.Worse))
	}
	for _, m := range movers.Better {
		changed = append(changed, fmt.Sprintf("%s +%d", m.Name, m.Better))
	}
	fmt.Fprintf(&b, "Subnets that changed in a day: %s.\n\n", strings.Join(changed, ", "))
	b.WriteString("| Hoster | Countries | Open | Measured | 7 days | Price, ₽/mo | SBP | Crypto | RU card | KYC | IP change | Upstreams | Registered | Ping from RU | Flags |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for i, r := range rows {
		fmt.Fprintf(&b, "| [%s](%s) | %s | %.1f%% | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.Name, r.Page, strings.Join(r.Countries, ", "), r.OpenPct, r.Measured, percent(r.Trend7), number(r.PriceRub),
			answer(r.SBP), answer(r.Crypto), answer(r.CardRu), answer(r.KYC), answer(r.IPChange),
			upstreamCell(r.Upstreams), registeredCell(r.Registered), pingCell(r.Ping, i < pinged), flags(r.Registered))
	}
	return b.String()
}

// pingCell is empty below the pinged hosters and a question mark where no probe got an answer.
func pingCell(p *Ping, asked bool) string {
	switch {
	case !asked:
		return ""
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
	var named []string
	for _, asn := range up {
		if name, ok := transits[asn]; ok {
			named = append(named, name)
		}
	}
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
