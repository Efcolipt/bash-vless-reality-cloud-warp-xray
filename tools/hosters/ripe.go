package main

import (
	"cmp"
	"context"
	"fmt"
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
		var body struct {
			Data struct {
				Resources []struct {
					Resource  string     `json:"resource"`
					Locations []location `json:"locations"`
				} `json:"located_resources"`
			} `json:"data"`
		}
		query := fmt.Sprintf("https://stat.ripe.net/data/maxmind-geo-lite-announced-by-as/data.json?resource=AS%d", asn)
		if err := getJSON(ctx, query, &body); err != nil {
			return nil, err
		}
		for _, r := range body.Data.Resources {
			if len(r.Locations) == 0 {
				continue
			}
			most := slices.MaxFunc(r.Locations, func(a, b location) int { return cmp.Compare(a.Covered, b.Covered) })
			if prefix, err := netip.ParsePrefix(r.Resource); err == nil && slices.Contains(countries, most.Country) {
				in = append(in, prefix)
			}
		}
	}
	return in, nil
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
		if err := getJSON(ctx, fmt.Sprintf("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS%d", asn), &body); err != nil {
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

// Registration is where subnets are registered in the RIPE database, which is where Google places their users.
type Registration struct {
	Countries []string `json:"countries"`
	Leased    bool     `json:"leased"`
	Seized    bool     `json:"seized"`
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
		if err := getJSON(ctx, query, &body); err != nil {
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
				}
			}
		}
	}
	if len(reg.Countries) == 0 {
		return Registration{}, fmt.Errorf("the RIPE database has no inetnum for %s", strings.Join(nets, ", "))
	}
	slices.Sort(reg.Countries)
	reg.Countries = slices.Compact(reg.Countries)
	return reg, nil
}
