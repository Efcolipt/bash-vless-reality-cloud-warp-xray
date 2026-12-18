#!/usr/bin/env bash
# Hosters in the Netherlands and Germany for a VPN exit reached from Russia. Red Atlas measures how many of a hoster's
# subnets open from Russian networks, whether a connection is cut after 16 KB, the price and the payment; RIPEstat
# and the RIPE database tell who carries the hoster's network and where its subnets are registered, which is where
# Google places the users. Writes hosters.md and hosters.json into the given folder.
#   tools/hosters.sh <folder>
set -euo pipefail

out="${1:?usage: tools/hosters.sh <folder>}"
atlas=https://atlas.redline.ac/api/v1
countries='["NL","DE"]'
# Transit networks with routes of their own into Russia, named in the table by their number.
transits='{"9002":"RETN","1299":"Arelion","174":"Cogent","6939":"HE","2914":"NTT","3257":"GTT","3356":"Lumen","20485":"TransTelecom","12389":"Rostelecom","6762":"Sparkle","6453":"Tata"}'

# Measured abroad in one of the countries, enough subnets to judge, and no 16 KB cut on any network Red Atlas tried.
hosters="$(curl -fsS -m 60 "$atlas/hosters" | jq -c --argjson countries "$countries" '[.hosters[]
  | select(.abroad and .measured >= 5 and any(.countries[]; IN($countries[])) and ((.cut.has_cut // false) | not))]')"

rows="[]"
while read -r hoster; do
  id="$(jq -r .id <<<"$hoster")"
  # Red Atlas allows 120 requests a minute.
  sleep 1
  asns="$(curl -fsS -m 60 "$atlas/hosters/$id" | jq -r '.asns[]?.asn')"
  upstreams="$(for asn in $asns; do
    curl -fsS -m 60 "https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS$asn" |
      jq -c '[.data.neighbours[] | select(.type == "left") | .asn]'
  done | jq -sc 'add // [] | unique')"
  # Three open subnets show how the hoster registers its addresses: country, and whether they are leased or seized.
  registration="$(curl -fsS -m 60 "$atlas/hosters/$id/subnets" |
    jq -r '[.subnets[] | select(.status == "open") | .net] | .[:3][]' |
    while read -r net; do
      curl -fsS -m 60 "https://rest.db.ripe.net/search.json?query-string=$net&flags=no-referenced&type-filter=inetnum" |
        jq -c '[.objects.object[]? | select(.type == "inetnum") | .attributes.attribute[]
          | select(.name == "country" or .name == "netname") | {(.name): .value}] | add // {}'
    done | jq -sc '{countries: (map(.country // empty) | unique),
      leased: any(.[]; .netname // "" | test("IPXO|INTERLIR|LIR-?SERVICES|IPBNB|BNB-NETWORK"; "i")),
      seized: any(.[]; .netname // "" | test("SEIZED"; "i"))}')"
  rows="$(jq -c --argjson hoster "$hoster" --argjson upstreams "$upstreams" --argjson transits "$transits" \
    --argjson registration "$registration" '. + [{
      name: $hoster.name, page: ("https://atlas.redline.ac" + $hoster.url), countries: $hoster.countries,
      open_pct: $hoster.open_pct, measured: $hoster.measured, ranked: $hoster.ranked, score: $hoster.score,
      trend7: $hoster.trend7, price_rub: $hoster.price_rub, sbp: $hoster.sbp, crypto: $hoster.crypto,
      card_ru: $hoster.card_ru, kyc: $hoster.kyc, ip_change: $hoster.ip_change,
      upstreams: ($upstreams | length), transits: [$upstreams[] | tostring | $transits[.] // empty],
      registered: $registration.countries, leased: $registration.leased, seized: $registration.seized
    }]' <<<"$rows")"
done < <(jq -c '.[]' <<<"$hosters")

rows="$(jq -c 'sort_by(-(.score // 0), .price_rub // 1e9)' <<<"$rows")"
mkdir -p "$out"
printf '%s\n' "$rows" >"$out/hosters.json"
{
  echo "# VPN exit hosters in the Netherlands and Germany"
  echo
  echo "Built $(date -u '+%Y-%m-%d %H:%M') UTC from [Red Atlas](https://atlas.redline.ac) and RIPE. Only hosters"
  echo "measured on at least five subnets with no 16 KB cut on any network tried. **Open** is the share of subnets that"
  echo "open from Russia; **Upstreams** counts the networks that carry the hoster, naming those with routes into Russia;"
  echo "**Registered** is where three open subnets are registered, which is where Google places users."
  echo
  echo "Changed in a day: $(curl -fsS -m 60 "$atlas/summary" | jq -r '.movers_24h | [(.worse[] | "\(.name) −\(.worse)"),
    (.better[] | "\(.name) +\(.better)")] | join(", ")') subnets."
  echo
  echo "| Hoster | Countries | Open | Measured | 7 days | Price, ₽/mo | SBP | Crypto | RU card | KYC | IP change | Upstreams | Registered | Flags |"
  echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"
  jq -r 'def yn: if . == true then "yes" elif . == false then "no" else (. // "") end;
    .[] | "| [\(.name)](\(.page)) | \(.countries | join(", ")) | \(.open_pct)% | \(.measured) | \(if .trend7 then "\(.trend7)%" else "" end) | \(.price_rub // "") | \(.sbp | yn) | \(.crypto | yn) | \(.card_ru | yn) | \(.kyc | yn) | \(.ip_change | yn) | \(.upstreams)\(if (.transits | length) > 0 then " (" + (.transits | join(", ")) + ")" else "" end) | \(.registered | join(", ")) | \([if .leased then "leased IPs" else empty end, if .seized then "SEIZED" else empty end] | join(", ")) |"' \
    "$out/hosters.json"
} >"$out/hosters.md"
