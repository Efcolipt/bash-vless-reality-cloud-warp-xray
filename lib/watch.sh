# Watch on the head, for the admins only: every hour each shared exit is reached from Russian home networks the way a
# client reaches it, and they hear only when the picture changes. Every morning they get the devices behind each
# subscription, whether the register blocks an exit's domain, and the hoster table. Messages go through the invite bot
# to the panel's Telegram admins.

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

# check_exits: reaches every shared exit and tells the admins what changed since the last run.
check_exits() {
  local exits exit address node result closed atlas state="" text="" previous=""
  exits="$(shared_exits)"
  while read -r exit; do
    address="$(jq -r .address <<<"$exit")" node="$(jq -r .node <<<"$exit")"
    # Globalping or Red Atlas down: the next hour measures again.
    result="$(reach_from_russia "$address")" || return 0
    atlas="$(curl -fsS -m 30 "https://atlas.redline.ac/api/v1/ip/$address" | jq -r '.subnet.status // "unknown"')" || return 0
    closed="$(jq -r 'map(select(.ok == 0) | "\(.network) (0/\(.total))") | join(", ")' <<<"$result")"
    state+="$node $closed $atlas"$'\n'
    if [[ -z "$closed" ]]; then
      text+="🟢 $node ($address): открывается из всех $(jq length <<<"$result") сетей"
    else
      text+="🔴 $node ($address): не открывается из $closed"
    fi
    text+=", Red Atlas: $atlas"$'\n'
  done < <(jq -c '.[]' <<<"$exits")
  [[ ! -s "$watch_state" ]] || previous="$(<"$watch_state")"
  [[ "$state" != "$previous" ]] || return 0
  install -D -m 600 /dev/null "$watch_state"
  printf '%s' "$state" >"$watch_state"
  tell_admins "$text"
}

# shared_exits: the address and node of every enabled shared inbound, once per address.
shared_exits() {
  jq -nc --argjson ids "$(shared_inbounds)" --argjson inbounds "$(api GET inbounds/list)" \
    --argjson nodes "$(api GET nodes/list)" '[$inbounds[] | select(.enable and (.id as $id | $ids | index($id)))
    | {address: .shareAddr, node: (.nodeId as $id | first($nodes[] | select(.id == $id) | .name) // "head")}] | unique'
}

# reach_from_russia <address>: HTTPS to the exit's port 443 from the fixed networks; per network, probes that got an
# answer and probes asked. The 1.8 KB request takes two segments, like a client's hybrid ClientHello, which some
# providers cut after the first (XTLS/Xray-core#7598).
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
  jq -c '[.results[] | {network: .probe.network, ok: (.result.status == "finished")}] | group_by(.network)
    | map({network: .[0].network, ok: (map(select(.ok)) | length), total: length})' <<<"$result"
}

# report: devices behind each subscription, the newest people, whether the register blocks an exit's domain, and
# where today's hoster table is.
report() {
  local now clients email devices lines="" domains register listed="" domain table
  now="$(date +%s)"
  table="$(git -C "$root" remote get-url origin)"
  table="${table%.git}/blob/hosters/hosters.md"
  clients="$(api GET clients/list)"
  for email in $(jq -r '.[] | select(.enable) | .email' <<<"$clients"); do
    devices="$(api POST "clients/hwids/$email" | jq -c --argjson day "$(((now - 86400) * 1000))" \
      '{all: length, day: map(select(.lastSeen > $day)) | length}')"
    lines+="$(jq -r --arg email "$email" '"\(.all)\t\($email): \(.all) устр., за сутки \(.day)"' <<<"$devices")"$'\n'
  done
  # The register blocks a domain and every name under it, and an exit's domain is the SNI of every handshake.
  domains="$(api GET inbounds/list | jq -r --argjson ids "$(shared_inbounds)" '.[] | select(.id as $id | $ids | index($id))
    | .streamSettings | fromjson? // . | (.realitySettings.serverNames[]?, .tlsSettings.serverName // empty)' | sort -u)"
  register="$(curl -fsSL -m 120 "$watch_register")"
  for domain in $domains; do
    while [[ "$domain" == *.* ]]; do
      grep -qxF "domain:$domain" <<<"$register" && listed+=" $domain"
      domain="${domain#*.}"
    done
  done
  tell_admins "$(printf 'Устройства по подпискам (больше всего сверху):\n%s\nНовых за сутки: %s\nРеестр РКН: %s\nХостеры NL/DE на сегодня: %s' \
    "$(sort -t$'\t' -k1,1nr <<<"$lines" | cut -f2 | head -15)" \
    "$(jq --argjson day "$(((now - 86400) * 1000))" '[.[] | select(.createdAt > $day)] | length' <<<"$clients")" \
    "${listed:-домены выходов не заблокированы}" "$table")"
}

# tell_admins <text>: the message to every admin of the panel's Telegram bot (tgBotChatId), through the invite bot.
tell_admins() {
  local admin
  for admin in $(api POST setting/all | jq -r '.tgBotChatId // "" | split(",")[] | split(":")[0] | gsub(" "; "")'); do
    telegram "$INVITE_BOT_TOKEN" sendMessage --data-urlencode "chat_id=$admin" --data-urlencode "text=$1" \
      --data-urlencode 'link_preview_options={"is_disabled":true}' >/dev/null
  done
}
