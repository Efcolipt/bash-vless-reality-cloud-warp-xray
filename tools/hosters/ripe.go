package main

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// transits are networks with routes of their own into Russia, named in the table by their number.
var transits = map[int]string{
	9002: "RETN", 1299: "Arelion", 174: "Cogent", 6939: "HE", 2914: "NTT", 3257: "GTT", 3356: "Lumen",
	20485: "TransTelecom", 12389: "Rostelecom", 6762: "Sparkle", 6453: "Tata",
}

var (
	leasedNet = regexp.MustCompile(`(?i)IPXO|INTERLIR|IPBNB|BNB-NETWORK`)
	seizedNet = regexp.MustCompile(`(?i)SEIZED`)
)

// intoRussia names the transits among the upstreams.
func intoRussia(up []int) []string {
	var named []string
	for _, asn := range up {
		if name, ok := transits[asn]; ok {
			named = append(named, name)
		}
	}
	return named
}

// location is where MaxMind places a share of a prefix.
type location struct {
	Country string  `json:"country"`
	Covered float64 `json:"covered_percentage"`
}

// locatedIn are the prefixes the ASNs announce that MaxMind, through RIPEstat, places mostly in one of the countries.
// Red Atlas does not say where a subnet is, and a hoster in several countries has most of its subnets elsewhere.
func locatedIn(ctx context.Context, asns []int, countries []string) ([]netip.Prefix, error) {
	var in []netip.Prefix
	for _, asn := range asns {
		resources, err := locatedBy(ctx, asn)
		if err != nil {
			return nil, err
		}
		for _, r := range resources {
			if len(r.Locations) == 0 {
				continue
			}
			most := slices.MaxFunc(r.Locations, func(a, b location) int { return cmp.Compare(a.Covered, b.Covered) })
			if prefix, err := netip.ParsePrefix(r.Resource); err == nil && slices.Contains(countries, most.Country) {
				in = append(in, prefix)
			}
		}
	}
	// Two of the hoster's networks can announce the same prefix.
	slices.SortFunc(in, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits())) })
	return slices.Compact(in), nil
}

// placed is where MaxMind places a prefix, by the share of it in each place.
type placed struct {
	Resource  string     `json:"resource"`
	Locations []location `json:"locations"`
}

// locatedBy is where MaxMind places every IPv4 prefix the network announces. RIPEstat answers for the whole network at
// once, but times out on one as large as Hetzner's, which is then asked prefix by prefix.
func locatedBy(ctx context.Context, asn int) ([]placed, error) {
	var whole struct {
		Data struct {
			Resources []placed `json:"located_resources"`
		} `json:"data"`
	}
	query := fmt.Sprintf("https://stat.ripe.net/data/maxmind-geo-lite-announced-by-as/data.json?resource=AS%d", asn)
	if err := get(ctx, query, &whole); err == nil {
		return whole.Data.Resources, nil
	}
	var announced struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	query = fmt.Sprintf("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d", asn)
	if err := get(ctx, query, &announced); err != nil {
		return nil, err
	}
	var all []placed
	for _, p := range announced.Data.Prefixes {
		if strings.Contains(p.Prefix, ":") {
			continue
		}
		var one struct {
			Data struct {
				Resources []placed `json:"located_resources"`
			} `json:"data"`
		}
		if err := get(ctx, "https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource="+p.Prefix, &one); err != nil {
			return nil, err
		}
		all = append(all, one.Data.Resources...)
	}
	return all, nil
}

// slash24s counts the IPv4 /24s the prefixes cover, a prefix inside another one counted once.
func slash24s(prefixes []netip.Prefix) int {
	n := 0
	for _, p := range prefixes {
		inside := slices.ContainsFunc(prefixes, func(q netip.Prefix) bool { return q.Bits() < p.Bits() && q.Contains(p.Addr()) })
		if p.Addr().Is4() && !inside {
			n += 1 << max(24-p.Bits(), 0)
		}
	}
	return n
}

// upstreams are the networks that carry any of these ASNs, from RIPEstat's view of BGP.
func upstreams(ctx context.Context, asns []int) ([]int, error) {
	all := []int{}
	for _, asn := range asns {
		var body struct {
			Data struct {
				Neighbours []struct {
					ASN  int    `json:"asn"`
					Type string `json:"type"`
				} `json:"neighbours"`
			} `json:"data"`
		}
		if err := get(ctx, fmt.Sprintf("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS%d", asn), &body); err != nil {
			return nil, err
		}
		for _, n := range body.Data.Neighbours {
			if n.Type == "left" {
				all = append(all, n.ASN)
			}
		}
	}
	slices.Sort(all)
	return slices.Compact(all), nil
}

// Registration is where subnets are registered in the RIPE database, which is where Google places their users unless
// the network publishes a geofeed: then Geofeed is the country the feed gives the first subnet, from GeofeedURL.
type Registration struct {
	Countries  []string `json:"countries"`
	Leased     bool     `json:"leased"`
	Seized     bool     `json:"seized"`
	GeofeedURL string   `json:"geofeed_url"`
	Geofeed    string   `json:"geofeed"`
}

var geofeedRemark = regexp.MustCompile(`(?i)^geofeed\s+(https?://\S+)`)

// located is the share of the sources that place the subnets in the countries: MaxMind, which picked them, the
// registration, and the geofeed where the network publishes one.
func (r *Registration) located() *float64 {
	if r == nil {
		return nil
	}
	agree, sources := 1.0, 2.0
	if !slices.ContainsFunc(r.Countries, func(c string) bool { return !slices.Contains(countries, c) }) {
		agree++
	}
	if r.GeofeedURL != "" {
		sources++
		if slices.Contains(countries, r.Geofeed) {
			agree++
		}
	}
	return value(agree / sources)
}

// geofeedCell is the country the geofeed gives, "none" without a feed.
func (r *Registration) geofeedCell() string {
	switch {
	case r == nil:
		return "?"
	case r.GeofeedURL == "":
		return "none"
	case r.Geofeed == "":
		return "not listed"
	default:
		return r.Geofeed
	}
}

// abroad is a registration Google and other services take for abroad: no subnet registered in Russia, leased or seized.
func (r Registration) abroad() bool {
	return !slices.Contains(r.Countries, "RU") && !r.Leased && !r.Seized
}

// cell is the countries for the table, a question mark where the RIPE database did not answer.
func (r *Registration) cell() string {
	if r == nil {
		return "?"
	}
	return strings.Join(r.Countries, ", ")
}

func (r *Registration) flags() string {
	if r == nil {
		return ""
	}
	var f []string
	if r.Leased {
		f = append(f, "leased IPs")
	}
	if r.Seized {
		f = append(f, "SEIZED")
	}
	return strings.Join(f, ", ")
}

func registration(ctx context.Context, nets []string) (Registration, error) {
	var reg Registration
	for _, net := range nets {
		var body struct {
			Objects struct {
				Object []struct {
					Type       string `json:"type"`
					Attributes struct {
						Attribute []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"attribute"`
					} `json:"attributes"`
				} `json:"object"`
			} `json:"objects"`
		}
		query := "https://rest.db.ripe.net/search.json?flags=no-referenced&type-filter=inetnum&query-string=" + url.QueryEscape(net)
		if err := get(ctx, query, &body); err != nil {
			return Registration{}, err
		}
		for _, o := range body.Objects.Object {
			if o.Type != "inetnum" {
				continue
			}
			for _, a := range o.Attributes.Attribute {
				switch a.Name {
				case "country":
					reg.Countries = append(reg.Countries, a.Value)
				case "netname":
					reg.Leased = reg.Leased || leasedNet.MatchString(a.Value)
					reg.Seized = reg.Seized || seizedNet.MatchString(a.Value)
				case "geofeed":
					reg.GeofeedURL = cmp.Or(reg.GeofeedURL, a.Value)
				case "remarks":
					if m := geofeedRemark.FindStringSubmatch(a.Value); m != nil {
						reg.GeofeedURL = cmp.Or(reg.GeofeedURL, m[1])
					}
				}
			}
		}
	}
	if len(reg.Countries) == 0 {
		return Registration{}, fmt.Errorf("the RIPE database has no inetnum for %s", strings.Join(nets, ", "))
	}
	slices.Sort(reg.Countries)
	reg.Countries = slices.Compact(reg.Countries)
	if reg.GeofeedURL != "" {
		// A feed that refuses this runner may still serve Google, so it does not count as a source either way.
		country, err := geofeedCountry(ctx, reg.GeofeedURL, nets[0])
		if err != nil {
			log.Printf("%s: %v", reg.GeofeedURL, err)
			reg.GeofeedURL = ""
		}
		reg.Geofeed = country
	}
	return reg, nil
}

// geofeedCountry is the country an RFC 8805 feed gives the subnet: lines of "prefix,country,region,city,".
func geofeedCountry(ctx context.Context, url, subnet string) (string, error) {
	addr, err := netip.ParseAddr(subnet)
	if err != nil {
		return "", err
	}
	var feed []byte
	if err := get(ctx, url, &feed); err != nil {
		return "", err
	}
	for line := range strings.Lines(string(feed)) {
		fields := strings.Split(strings.TrimSpace(line), ",")
		if prefix, err := netip.ParsePrefix(fields[0]); err == nil && len(fields) > 1 && prefix.Contains(addr) {
			return fields[1], nil
		}
	}
	return "", nil
}

// rpki is RPKI's verdict on the route that carries the subnet: valid, invalid, or unknown where no ROA covers it.
func rpki(ctx context.Context, subnet string) (string, error) {
	var route struct {
		Data struct {
			Prefix string   `json:"prefix"`
			ASNs   []string `json:"asns"`
		} `json:"data"`
	}
	if err := get(ctx, "https://stat.ripe.net/data/network-info/data.json?resource="+subnet, &route); err != nil {
		return "", err
	}
	if route.Data.Prefix == "" || len(route.Data.ASNs) == 0 {
		return "", fmt.Errorf("%s is not announced", subnet)
	}
	var verdict struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	query := fmt.Sprintf("https://stat.ripe.net/data/rpki-validation/data.json?resource=AS%s&prefix=%s",
		route.Data.ASNs[0], route.Data.Prefix)
	err := get(ctx, query, &verdict)
	return verdict.Data.Status, err
}
