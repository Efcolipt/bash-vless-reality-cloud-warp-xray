# Watch on the head, for the admins only: every hour each shared exit is reached from Russian home networks the way a
# client reaches it, and they hear only when the picture changes. Every morning they get the exits' state anyway,
# whether the register blocks an exit's domain, and the hoster table. Messages go through the invite bot to the
# panel's Telegram admins.

watch_state=/var/lib/vpn-watch/exits
# Fixed networks, so an hour compares with the last one: MGTS, Quantum, Beeline, MTS, Rostelecom, Dom.ru in St
# Petersburg. Globalping has no probes on mobile networks.
watch_networks='[{"magic":"AS25513","limit":2},{"magic":"AS12418","limit":2},{"magic":"AS3216","limit":2},{"magic":"AS8359","limit":2},{"magic":"AS12389","limit":2},{"magic":"AS41733","limit":2}]'
watch_register=https://github.com/runetfreedom/russia-blocked-geosite/releases/latest/download/ru-blocked.txt

# install_watch: the hourly exit check and the morning report as timers.
install_watch() {
  require_root
  [[ -s "$invite_env" ]] || die "Install the invite bot first: the watch writes through it."
  log "Exit check every hour, device report every morning"
  cat >/etc/systemd/system/vpn-check-exits.service <<UNIT
[Unit]
Description=Reach every shared exit from Russian networks

[Service]
Type=oneshot
EnvironmentFile=$invite_env
ExecStart=$root/install.sh check-exits
UNIT
  cat >/etc/systemd/system/vpn-check-exits.timer <<UNIT
[Unit]
Description=Reach every shared exit from Russian networks every hour

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  cat >/etc/systemd/system/vpn-report.service <<UNIT
[Unit]
Description=Devices per subscription and the register check

[Service]
Type=oneshot
EnvironmentFile=$invite_env
ExecStart=$root/install.sh report
UNIT
  cat >/etc/systemd/system/vpn-report.timer <<UNIT
[Unit]
Description=Devices per subscription and the register check every morning

[Timer]
OnCalendar=*-*-* 09:00 Europe/Moscow
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now -q vpn-check-exits.timer vpn-report.timer
}

# check_exits: measures the exits and tells the admins when the picture differs from the last run.
check_exits() {
  local previous=""
  # Globalping or Red Atlas down: the next hour measures again.
  measure_exits "$(shared_exits)" || return 0
  [[ ! -s "$watch_state" ]] || previous="$(<"$watch_state")"
  [[ "$exits_state" != "$previous" ]] || return 0
  install -D -m 600 /dev/null "$watch_state"
  printf '%s' "$exits_state" >"$watch_state"
  tell_admins "$exits_text"
}

# measure_exits <exits>: reaches every exit of shared_exits; sets exits_text for people, exits_hosters (the exits'
# Red Atlas hoster IDs) and exits_state, which leaves out probe counts and timings, so an hour compares with the last
# one by what is closed and Red Atlas's verdict alone.
measure_exits() {
  local exit address node result closed atlas
  exits_state="" exits_text="" exits_hosters=""
  while read -r exit; do
    address="$(jq -r .address <<<"$exit")" node="$(jq -r .node <<<"$exit")"
    result="$(reach_from_russia "$address")" || return
    atlas="$(curl -fsS -m 30 "https://atlas.redline.ac/api/v1/ip/$address" | jq -c '.subnet // {}')" || return
    closed="$(jq -r '.networks | map(select(.ok == 0) | "\(.network) (0/\(.total))") | join(", ")' <<<"$result")"
    exits_state+="$node $closed $(jq -r '.status // "unknown"' <<<"$atlas")"$'\n'
    exits_hosters+="$(jq -r '.hoster_id // empty' <<<"$atlas")"$'\n'
    if [[ -z "$closed" ]]; then
      exits_text+="🟢 $node ($address): открывается из всех $(jq '.networks | length' <<<"$result") сетей"
    else
      exits_text+="🔴 $node ($address): не открывается из $closed"
    fi
    exits_text+=", ответ из РФ ~$(jq '.ms' <<<"$result") мс, Red Atlas: $(jq -r '.status // "unknown"' <<<"$atlas")"$'\n'
  done < <(jq -c '.[]' <<<"$1")
}

# shared_exits: every address the enabled shared inbounds hand out, with its node and the SNI domains served there.
shared_exits() {
  jq -nc --argjson ids "$(shared_inbounds)" --argjson inbounds "$(api GET inbounds/list)" \
    --argjson nodes "$(api GET nodes/list)" '[$inbounds[] | select(.enable and (.id as $id | $ids | index($id)))
    | {address: .shareAddr, node: (.nodeId as $id | first($nodes[] | select(.id == $id) | .name) // "head"),
      domains: [.streamSettings | fromjson? // . | (.realitySettings.serverNames[]?, .tlsSettings.serverName // empty)]}]
    | group_by(.address) | map({address: .[0].address, node: .[0].node, domains: (map(.domains[]) | unique)})'
}

# reach_from_russia <address>: HTTPS to the exit's port 443 from the fixed networks; per network, probes that got an
# answer and probes asked, and the median time to the whole answer. The 1.8 KB request takes two segments, like a
# client's hybrid ClientHello, which some providers cut after the first (XTLS/Xray-core#7598).
reach_from_russia() {
  local id result
  id="$(jq -nc --arg target "$1" --argjson locations "$watch_networks" '{
    type: "http", target: $target, locations: $locations,
    measurementOptions: { protocol: "HTTPS", port: 443, request: { method: "GET", path: ("/" + "a" * 1800) } }
  }' | curl -fsS -m 30 -H 'Content-Type: application/json' --data-binary @- https://api.globalping.io/v1/measurements |
    jq -r .id)" || return
  for _ in {1..40}; do
    result="$(curl -fsS -m 30 "https://api.globalping.io/v1/measurements/$id")" || return
    [[ "$(jq -r .status <<<"$result")" == in-progress ]] || break
    sleep 3
  done
  jq -c '{
    networks: ([.results[] | {network: .probe.network, ok: (.result.status == "finished")}] | group_by(.network)
      | map({network: .[0].network, ok: (map(select(.ok)) | length), total: length})),
    ms: ([.results[] | .result.timings.total // empty] | sort | if length > 0 then .[length / 2 | floor] else null end)
  }' <<<"$result"
}

# report: the exits as the hourly check sees them, what Red Atlas found for their hosters on mobile networks, whether
# the register blocks an exit's domain, and where today's hoster table is.
report() {
  local exits register listed="" domain mobile table
  exits="$(shared_exits)"
  measure_exits "$exits" || exits_text="Globalping или Red Atlas не ответили, замер в следующий час."$'\n'
  # Globalping has no mobile probes; Red Atlas tries each hoster's addresses from mobile networks for the 16 KB cut.
  mobile="$(curl -fsS -m 60 https://atlas.redline.ac/api/v1/hosters | jq -r --arg ids "$exits_hosters" '
    ($ids | split("\n") | map(select(. != ""))) as $ids
    | .hosters[] | select(.id as $id | $ids | index($id)) | "\(.name): \(if (.cut.red // "") != "" then .cut.red else .cut.calm end)"')" ||
    mobile="Red Atlas не ответил."
  # The register blocks a domain and every name under it, and an exit's domain is the SNI of every handshake.
  register="$(curl -fsSL -m 120 "$watch_register")"
  for domain in $(jq -r '.[].domains[]' <<<"$exits"); do
    while [[ "$domain" == *.* ]]; do
      grep -qxF "domain:$domain" <<<"$register" && listed+=" $domain"
      domain="${domain#*.}"
    done
  done
  table="$(git -C "$root" remote get-url origin)"
  table="${table%.git}/blob/hosters/hosters.md"
  tell_admins "$(printf 'Сводка по серверам:\n%s\nМобильные сети (Red Atlas по хостеру):\n%s\n\nРеестр РКН: %s\nХостеры NL/DE на сегодня: %s' \
    "$exits_text" "$mobile" "${listed:-домены выходов не заблокированы}" "$table")"
}

# tell_admins <text>: the message to every admin of the panel's Telegram bot (tgBotChatId), through the invite bot.
tell_admins() {
  local admin
  for admin in $(api POST setting/all | jq -r '.tgBotChatId // "" | split(",")[] | split(":")[0] | gsub(" "; "")'); do
    telegram "$INVITE_BOT_TOKEN" sendMessage --data-urlencode "chat_id=$admin" --data-urlencode "text=$1" \
      --data-urlencode 'link_preview_options={"is_disabled":true}' >/dev/null
  done
}
