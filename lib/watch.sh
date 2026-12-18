# Watch on the head, for the admins only: every hour each shared exit is reached from Russian home networks the way a
# client reaches it, and they hear only when the picture changes. Every morning they get the exits' state anyway, what
# Red Atlas found for their hosters on mobile networks, whether the register blocks an exit's domain, and the hoster
# table. Messages go through the invite bot to the panel's Telegram admins, who must have pressed Start there.

watch_state=/var/lib/vpn-watch/exits
# Fixed home networks by ASN, with the name the messages use, so an hour compares with the last one: every Russian
# home network Globalping has probes in among the federal providers and in St Petersburg (Dom.ru's two, SkyNet,
# Citytelecom). It has none on mobile networks, MegaFon, T2 or Yota.
watch_networks='{"25513":"МГТС","12418":"Quantum","3216":"Билайн","8359":"МТС","12389":"Ростелеком","24955":"Уфанет","41733":"Дом.ру СПб","51570":"Дом.ру СПб-2","35807":"SkyNet","28762":"Ситителеком"}'
watch_register=https://github.com/runetfreedom/russia-blocked-geosite/releases/latest/download/ru-blocked.txt

# install_watch: the hourly exit check and the morning report as timers.
install_watch() {
  require_root
  [[ -s "$invite_env" ]] || die "Install the invite bot first: the watch writes through it."
  log "Exit check every hour, report every morning"
  schedule vpn-check-exits check-exits "Reach every shared exit from Russian networks" \
    $'OnCalendar=hourly\nPersistent=true' "$invite_env"
  schedule vpn-report report "Morning report on the exits, the register and the hoster table" \
    $'OnCalendar=*-*-* 09:00 Europe/Moscow\nPersistent=true' "$invite_env"
}

# check_exits: measures the exits and tells the admins when the picture differs from the last run. The state is kept
# only once the message went out, so a failed message is sent again the next hour.
check_exits() {
  local exits previous=""
  # The panel, Globalping or Red Atlas down: the next hour measures again.
  exits="$(shared_exits)" && [[ "$exits" != "[]" ]] || return 0
  measure_exits "$exits" || return 0
  [[ ! -s "$watch_state" ]] || previous="$(<"$watch_state")"
  [[ "$exits_state" != "$previous" ]] || return 0
  tell_admins "🔔 <b>VPN изменился</b>"$'\n'"$exits_text" || return 0
  install -D -m 600 /dev/null "$watch_state"
  printf '%s' "$exits_state" >"$watch_state"
}

# measure_exits <exits>: reaches every exit of shared_exits; sets exits_text, one line per exit for the admins,
# exits_hosters (the exits' Red Atlas hoster IDs) and exits_state: the closed networks and Red Atlas's verdict, without
# timings, so an hour compares with the last one by what changed for users.
measure_exits() {
  local exit address node result atlas closed
  exits_state="" exits_text="" exits_hosters=""
  while read -r exit; do
    address="$(jq -r .address <<<"$exit")" node="$(jq -r .node <<<"$exit")"
    result="$(reach_from_russia "$address")" || return
    atlas="$(curl -fsS -m 30 "https://atlas.redline.ac/api/v1/ip/$address" | jq -c '.subnet // {}')" || return
    closed="$(jq -r '.closed | join(", ")' <<<"$result")"
    exits_state+="$node: $closed; $(jq -r '.status // "unknown"' <<<"$atlas"). "
    exits_hosters+="$(jq -r '.hoster_id // empty' <<<"$atlas") "
    # Red Atlas is named only when its verdict on the subnet is not "open".
    exits_text+="$(jq -nr --arg node "$node" --arg closed "$closed" --argjson result "$result" --argjson atlas "$atlas" '
      (if $closed == "" then "🟢 <b>\($node)</b>" else "🔴 <b>\($node)</b> · закрыт: \($closed)" end)
      + (if $result.ms then " · ~\($result.ms) мс" else "" end)
      + ({partial: "не из всех сетей", mixed: "часть адресов закрыта", blocked: "заблокирован", down: "не работает"}
        [$atlas.status // ""] | if . then " · Red Atlas: " + . else "" end)')"$'\n'
  done < <(jq -c '.[]' <<<"$1")
}

# shared_exits: every address the enabled shared inbounds hand out, with its node and the SNI domains served there.
shared_exits() {
  api GET inbounds/list | jq -c --argjson ids "$(api GET clients/list | shared_inbounds)" \
    --argjson nodes "$(api GET nodes/list)" '[.[] | select(.enable and (.id | IN($ids[])))
    | {address: .shareAddr, node: (.nodeId as $id | first($nodes[] | select(.id == $id) | .name) // "head"),
      domains: [.streamSettings | .realitySettings.serverNames[]?, (.tlsSettings.serverName // empty)]}]
    | group_by(.address) | map({address: .[0].address, node: .[0].node, domains: (map(.domains[]) | unique)})'
}

# reach_from_russia <address>: HTTPS to the exit's port 443 from the fixed networks; the networks where no probe got
# an answer, by name, and the median time to the whole answer. The 1.8 KB request takes two segments, like a client's
# hybrid ClientHello, which some providers cut after the first (XTLS/Xray-core#7598).
reach_from_russia() {
  local id result
  id="$(jq -nc --arg target "$1" --argjson networks "$watch_networks" '{
    type: "http", target: $target, locations: ($networks | keys | map({magic: ("AS" + .), limit: 2})),
    measurementOptions: { protocol: "HTTPS", port: 443, request: { method: "GET", path: ("/" + "a" * 1800) } }
  }' | curl -fsS -m 30 -H 'Content-Type: application/json' --data-binary @- https://api.globalping.io/v1/measurements |
    jq -r .id)" || return
  for _ in {1..40}; do
    result="$(curl -fsS -m 30 "https://api.globalping.io/v1/measurements/$id")" || return
    [[ "$(jq -r .status <<<"$result")" == in-progress ]] || break
    sleep 3
  done
  jq -c --argjson networks "$watch_networks" '{
    closed: ([.results[] | {asn: (.probe.asn | tostring), ok: (.result.status == "finished")}] | group_by(.asn)
      | map(select(all(.[]; .ok | not)) | $networks[.[0].asn] // ("AS" + .[0].asn))),
    ms: ([.results[] | .result.timings.total // empty] | sort | if length > 0 then .[length / 2 | floor] else null end)
  }' <<<"$result"
}

# report: the exits as the hourly check sees them, what Red Atlas found for their hosters on mobile networks, whether
# the register blocks an exit's domain, and where today's hoster table is.
report() {
  local exits register listed="" domain mobile table
  exits="$(shared_exits)" || exits="[]"
  measure_exits "$exits" || exits_text="❔ замер не прошёл (панель, Globalping или Red Atlas), повторю через час"$'\n'
  # Globalping has no mobile probes; Red Atlas tries each hoster's addresses from mobile networks for the 16 KB cut.
  mobile="$(curl -fsS -m 60 https://atlas.redline.ac/api/v1/hosters | jq -r --arg ids "$exits_hosters" '
    ($ids | split(" ") | map(select(. != ""))) as $ids
    | [.hosters[] | select(.id | IN($ids[])) | (if .cut.has_cut then "⚠️ " else "✅ " end) + .name] | join("  ")')" ||
    mobile="❔ Red Atlas не ответил"
  # The register blocks a domain and every name under it, and an exit's domain is the SNI of every handshake.
  if register="$(curl -fsSL -m 120 "$watch_register")"; then
    for domain in $(jq -r '.[].domains[]' <<<"$exits"); do
      while [[ "$domain" == *.* ]]; do
        grep -qxF "domain:$domain" <<<"$register" && listed+=" $domain"
        domain="${domain#*.}"
      done
    done
    listed="${listed:+⚠️ в реестре:$listed}"
  else
    listed="❔ список не скачался"
  fi
  table="$(git -C "$root" remote get-url origin)"
  table="${table%.git}/blob/hosters/hosters.md"
  tell_admins "$(printf '☀️ <b>Сводка VPN</b>\n%s📱 Мобильные: %s\n🛡 РКН: %s\n📊 <a href="%s">Хостеры NL/DE</a>' \
    "$exits_text" "$mobile" "${listed:-✅ чисто}" "$table")"
}

# tell_admins <text>: the message to every admin of the panel's Telegram bot through the invite bot; fails only when no
# admin got it, so an admin who blocked the bot holds back neither the others nor the stored state. tgBotChatId is
# "chat[:topic],…"; a topic is the panel bot's, so the invite bot writes to the chat itself.
tell_admins() {
  local admin sent=1
  for admin in $(api POST setting/all | jq -r '.tgBotChatId // "" | split(",")[] | split(":")[0] | gsub(" "; "")'); do
    reply "$admin" "$1" --data-urlencode parse_mode=HTML && sent=0
  done
  return "$sent"
}
