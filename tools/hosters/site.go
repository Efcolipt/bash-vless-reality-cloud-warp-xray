package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"strings"
)

// Site is what was read on a hoster's own pages for the terms neither Red Atlas nor HosterGuide knows, each with the
// page it came from; facts.json holds them as of their day and is refreshed by hand.
type Site struct {
	ID      string `json:"id"`
	Checked string `json:"checked"`
	Price   *struct {
		Amount   float64  `json:"amount"`
		Currency string   `json:"currency"`
		Plan     string   `json:"plan"`
		Source   string   `json:"source"`
		Rub      *float64 `json:"rub"`
	} `json:"price"`
	Traffic *struct {
		Policy string `json:"policy"`
		Note   string `json:"note"`
		Source string `json:"source"`
	} `json:"traffic"`
	Payment *struct {
		Card   *bool  `json:"card"`
		PayPal *bool  `json:"paypal"`
		Crypto *bool  `json:"crypto"`
		SBP    *bool  `json:"sbp"`
		CardRu *bool  `json:"card_ru"`
		Source string `json:"source"`
	} `json:"payment"`
	KYC *struct {
		Required *bool  `json:"required"`
		Note     string `json:"note"`
		Source   string `json:"source"`
	} `json:"kyc"`
	IPChange *struct {
		Available *bool  `json:"available"`
		Price     string `json:"price"`
		Source    string `json:"source"`
	} `json:"ip_change"`
	Hourly *struct {
		Value  *bool  `json:"value"`
		Source string `json:"source"`
	} `json:"hourly"`
	VPNAllowed *struct {
		Value  *bool  `json:"value"`
		Quote  string `json:"quote"`
		Source string `json:"source"`
	} `json:"vpn_allowed"`
}

//go:embed facts.json
var facts []byte

// sites are the read terms by Red Atlas's hoster id, their prices in rubles at the Bank of Russia's rate of the day.
func sites(ctx context.Context) (map[string]*Site, error) {
	var all []*Site
	if err := json.Unmarshal(facts, &all); err != nil {
		return nil, err
	}
	var cbr struct {
		Valute map[string]struct {
			Nominal float64 `json:"Nominal"`
			Value   float64 `json:"Value"`
		} `json:"Valute"`
	}
	// Without the day's rate the facts stay and only their prices go without rubles.
	if err := get(ctx, "https://www.cbr-xml-daily.ru/daily_json.js", &cbr); err != nil {
		log.Print(err)
	}
	byID := make(map[string]*Site, len(all))
	for _, s := range all {
		if s.Price != nil {
			if s.Price.Currency == "RUB" {
				s.Price.Rub = value(s.Price.Amount)
			} else if rate, ok := cbr.Valute[s.Price.Currency]; ok && rate.Nominal > 0 {
				s.Price.Rub = value(s.Price.Amount * rate.Value / rate.Nominal)
			}
		}
		byID[s.ID] = s
	}
	return byID, nil
}

func yesNo(b *bool) string {
	if b == nil {
		return ""
	}
	return map[bool]string{true: "yes", false: "no"}[*b]
}

// siteKYC, siteHourly, siteIPChange and siteVPN are the read answer, empty where it was not found.
func (s *Site) siteKYC() string {
	if s == nil || s.KYC == nil || s.KYC.Required == nil {
		return ""
	}
	return cell(strings.TrimSpace(yesNo(s.KYC.Required) + " " + paren(s.KYC.Note)))
}

func (s *Site) siteHourly() string {
	if s == nil || s.Hourly == nil {
		return ""
	}
	return yesNo(s.Hourly.Value)
}

func (s *Site) siteIPChange() string {
	if s == nil || s.IPChange == nil || s.IPChange.Available == nil {
		return ""
	}
	return cell(strings.TrimSpace(yesNo(s.IPChange.Available) + " " + paren(s.IPChange.Price)))
}

func (s *Site) siteVPN() string {
	if s == nil || s.VPNAllowed == nil {
		return ""
	}
	return yesNo(s.VPNAllowed.Value)
}

func paren(note string) string {
	if note == "" {
		return ""
	}
	return fmt.Sprintf("(%s)", note)
}
