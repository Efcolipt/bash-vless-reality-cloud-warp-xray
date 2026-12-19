# Watch on the head, for the admins only, through the invite bot: the panel's own Telegram bot is turned off, so the
# admins have one bot. Every hour each shared exit is reached from Russian home networks the way a client reaches it
# and pinged from them, looked up in Red Atlas and in the panel's node list; the subscription server is reached too,
# Red Atlas tells whether the exits' hosters are cut on mobile networks, the register is searched for the exits'
# domains, and the panel tells whose subscription ends or is off. The admins hear when that picture changes; every
# morning they get it anyway with the hoster table and the panel's database. Logins to the panel reach them as the
# panel logs them.

watch_state=/var/lib/vpn-watch/exits
# Fixed home networks by ASN, with the name the messages use, so an hour compares with the last one: every Russian
# home network Globalping has probes in among the federal providers and in St Petersburg (Dom.ru's two, SkyNet,
# Citytelecom). It has none on mobile networks, MegaFon, T2 or Yota.
watch_networks='{"25513":"МГТС","12418":"Quantum","3216":"Билайн","8359":"МТС","12389":"Ростелеком","24955":"Уфанет","41733":"Дом.ру СПб","51570":"Дом.ру СПб-2","35807":"SkyNet","28762":"Ситителеком"}'
watch_register=https://github.com/runetfreedom/russia-blocked-geosite/releases/latest/download/ru-blocked.txt

# install_watch: the hourly check with the morning report and the login watch, then the panel's own bot goes off.
install_watch() {
  require_root
  [[ -s "$invite_env" ]] || die "Install the invite bot first: the watch writes through it."
  load_panel
  log "Hourly check, morning report and panel logins through the invite bot"
  schedule vpn-watch watch-check "Check the VPN from Russia every hour, report every morning" \
    $'OnCalendar=hourly\nPersistent=true' "$invite_env"
  daemon vpn-panel-logins watch-logins "Tell the admins of every login to the panel" "$invite_env"
  # tgBotChatId stays: it names the admins the invite bot writes to.
  api POST setting/all | jq -c '.tgBotEnable = false' |
    api POST setting/update -H 'Content-Type: application/json' --data-binary @- >/dev/null
  api POST setting/restartPanel >/dev/null
}

# watch_check: the picture every hour. At 09:00 Moscow time it goes out as the morning report; otherwise only when it
# differs from the last one told, and a source down skips the hour. The state is kept only once a message went out, so
# a failed one goes out again the next hour.
watch_check() {
  local settings state previous complete=1
  settings="$(api POST setting/all)"
  picture "$settings" || complete=0
  state="$(jq -c 'map(del(.now))' <<<"$picture_facts")"
  previous="$(cat "$watch_state" 2>/dev/null)" || :
  if [[ "$(TZ=Europe/Moscow date +%H)" == 09 ]]; then
    morning_report "$settings" || return 0
  else
    ((complete)) && [[ "$state" != "$previous" ]] || return 0
    tell_admins "$settings" "🔔 <b>VPN изменился</b>"$'\n'"$(picture_text)" || return 0
  fi
  ((complete)) || return 0
  install -D -m 600 /dev/null "$watch_state"
  printf '%s' "$state" >"$watch_state"
}

# morning_report <settings>: the picture and the hoster table, then the panel's database as a file.
morning_report() {
  local table folder files admin
  table="$(git -C "$root" remote get-url origin)"
  tell_admins "$1" "☀️ <b>Сводка VPN</b>"$'\n'"$(picture_text)"$'\n'"📊 <a href=\"${table%.git}/blob/hosters/hosters.md\">Хостеры NL/DE</a>" ||
    return
  folder="$(mktemp -d)"
  # The panel names the file by its address and the time.
  (cd "$folder" && curl -fsS -OJ -H "Authorization: Bearer $XUI_API_TOKEN" "$panel/panel/api/server/getDb")
  files=("$folder"/*)
  for admin in $(admins "$1"); do
    telegram "$INVITE_BOT_TOKEN" sendDocument --form-string "chat_id=$admin" -F "document=@${files[0]}" \
      --form-string "caption=💾 База панели" >/dev/null || :
  done
  rm -rf "$folder"
}

# picture <settings>: every check as a JSON array of facts in picture_facts, each keeping what moves without anything
# going wrong (timings, the online count, the head's load) under "now"; fails when a source did not answer, whose fact
# then says so.
picture() {
  local clients exits exit facts=() failed=0
  if ! clients="$(api GET clients/list)" || ! exits="$(shared_exits "$clients")"; then
    picture_facts='[{"kind":"panel","failed":true}]'
    return 1
  fi
  set_subscription_base "$(panel_host)" "$1"
  while read -r exit; do
    add_fact "$(jq -c '{kind: "exit", node, failed: true}' <<<"$exit")" exit_fact "$exit"
  done < <(jq -c '.[]' <<<"$exits")
  add_fact '{"kind":"subscription","failed":true}' subscription_fact
  add_fact '{"kind":"mobile","failed":true}' mobile_fact \
    "$(printf '%s\n' "${facts[@]}" | jq -sc 'map(.hoster // empty) | unique')"
  add_fact '{"kind":"register","failed":true}' register_fact "$exits"
  add_fact '{"kind":"panel","failed":true}' panel_fact "$clients"
  picture_facts="$(printf '%s\n' "${facts[@]}" | jq -sc .)"
  return "$failed"
}

# add_fact <failed fact> <command…>: appends the command's fact to the calling picture's facts, or the failed fact and
# marks the picture failed.
add_fact() {
  local fact
  if fact="$("${@:2}")"; then
    facts+=("$fact")
  else
    facts+=("$1")
    failed=1
  fi
}

# exit_fact <exit>: the exit reached and pinged from the fixed networks, with Red Atlas's verdict on its subnet. Loss
# counts as a change when it is the median, so most networks see it.
exit_fact() {
  local address reach ping atlas
  address="$(jq -r .address <<<"$1")"
  reach="$(reach_from_russia "$address" 443)" &&
    ping="$(ping_from_russia "$address" "$(jq -r .id <<<"$reach")")" &&
    atlas="$(curl -fsS -m 30 "https://atlas.redline.ac/api/v1/ip/$address" | jq -c '.subnet // {}')" || return
  jq -nc --argjson exit "$1" --argjson reach "$reach" --argjson ping "$ping" --argjson atlas "$atlas" '
    {kind: "exit", node: $exit.node, down: $exit.down, closed: $reach.closed, lossy: (($ping.loss // 0) > 0),
      atlas: $atlas.status, hoster: $atlas.hoster_id, now: {ms: $ping.ms, loss: $ping.loss}}'
}

# subscription_fact: the subscription server reached from the fixed networks.
subscription_fact() {
  reach_from_russia "$(panel_host)" "$subscription_port" | jq -c '{kind: "subscription", closed}'
}

# mobile_fact <hoster ids>: Red Atlas's 16 KB cut test of the exits' hosters from mobile networks, which Globalping has
# no probes on; the operators it cut on, or null.
mobile_fact() {
  curl -fsS -m 60 https://atlas.redline.ac/api/v1/hosters | jq -c --argjson ids "$1" '
    {kind: "mobile", hosters: [.hosters[] | select(.id | IN($ids[]))
      | {name, cut: (if .cut.has_cut then [.cut.nets[]? | select(.cut > 0) | .operator] | unique else null end)}]}'
}

# register_fact <exits>: the exits' domains the register lists. It blocks a domain and every name under it, and an
# exit's domain is the SNI of every handshake.
register_fact() {
  local register domain names=()
  register="$(curl -fsSL -m 120 "$watch_register")" || return
  for domain in $(jq -r '.[].domains[]' <<<"$1"); do
    while [[ "$domain" == *.* ]]; do
      names+=("domain:$domain")
      domain="${domain#*.}"
    done
  done
  { grep -xF -f <(printf '%s\n' "${names[@]}") <<<"$register" || :; } |
    jq -Rsc '{kind: "register", listed: (split("\n") | map(select(. != "") | ltrimstr("domain:")) | unique)}'
}

# panel_fact <clients>: the subscriptions with an end date or switched off, who is online, the head's memory and disk.
panel_fact() {
  local online status
  online="$(api POST clients/onlines)" && status="$(api GET server/status)" || return
  TZ=Europe/Moscow jq -nc --argjson clients "$1" --argjson online "$online" --argjson status "$status" '{kind: "panel",
    ends: [$clients[] | select(.enable and .expiryTime > 0)
      | "\(.email) до \(.expiryTime / 1000 | strflocaltime("%d.%m"))"],
    off: [$clients[] | select(.enable | not) | .email],
    now: {online: ($online | length), ram: ($status.mem.current * 100 / $status.mem.total | round),
      disk: ($status.disk.current * 100 / $status.disk.total | round)}}'
}

# picture_text: picture_facts as one line per check in Telegram's HTML.
picture_text() {
  jq -r 'def names: map(@html) | join(", ");
    .[] | if .failed then
      "❔ " + {exit: "<b>\(.node | @html)</b>", subscription: "Подписка", mobile: "Мобильные", register: "РКН",
        panel: "Панель"}[.kind] + " · не проверено"
    elif .kind == "exit" then
      if .down then "🔴 <b>\(.node | @html)</b> · \(.down | @html)"
      else
        (if .closed == [] then "🟢" else "🔴" end) + " <b>\(.node | @html)</b>"
        + (if .closed == [] then "" else " · закрыт: \(.closed | names)" end)
        + (if .now.ms then " · пинг \(.now.ms | round) мс" else "" end)
        + (if .lossy then " · потери \(.now.loss | round)%" else "" end)
        + ({partial: "не из всех сетей", mixed: "часть адресов закрыта", blocked: "заблокирован", down: "не работает"}
          [.atlas // ""] | if . then " · Red Atlas: \(.)" else "" end)
      end
    elif .kind == "subscription" then
      "📥 Подписка " + (if .closed == [] then "🟢" else "🔴 закрыта: \(.closed | names)" end)
    elif .kind == "mobile" then
      "📱 Мобильные " + (.hosters | map(if .cut == null then "✅ \(.name | @html)"
        else "⚠️ \(.name | @html)" + (if .cut == [] then "" else ": \(.cut | names)" end) end) | join("  "))
    elif .kind == "register" then
      "🛡 РКН " + (if .listed == [] then "✅" else "⚠️ \(.listed | names)" end)
    else
      "👥 Онлайн \(.now.online)" + (if .ends == [] then "" else " · ⏳ \(.ends | names)" end)
        + (if .off == [] then "" else " · ⛔ \(.off | names)" end)
        + "\n🖥 Голова · RAM \(.now.ram)% · диск \(.now.disk)%"
    end' <<<"$picture_facts"
}

# shared_exits <clients>: every address the enabled shared inbounds hand out, with its node, what is down there as the
# panel sees it, and the SNI domains served there.
shared_exits() {
  api GET inbounds/list | jq -c --argjson ids "$(shared_inbounds <<<"$1")" --argjson nodes "$(api GET nodes/list)" '
    [.[] | select(.enable and (.id | IN($ids[])))
    | (.nodeId as $id | [$nodes[] | select(.id == $id)] | first) as $node
    | {address: .shareAddr, node: ($node.name // "head"),
      down: (if $node == null then null
        elif $node.status != "online" then "нет связи с панелью"
        elif $node.xrayState != "running" then "Xray: " + (($node.xrayError // "") | if . == "" then $node.xrayState else . end)
        else null end),
      domains: [.streamSettings | .realitySettings.serverNames[]?, (.tlsSettings.serverName // empty)]}]
    | group_by(.address) | map(.[0] + {domains: (map(.domains[]) | unique)})'
}

# globalping <measurement>: runs a Globalping measurement and prints it finished, with its ID.
globalping() {
  local id result
  id="$(curl -fsS -m 30 -H 'Content-Type: application/json' --data-binary "$1" \
    https://api.globalping.io/v1/measurements | jq -r .id)" || return
  for _ in {1..40}; do
    result="$(curl -fsS -m 30 "https://api.globalping.io/v1/measurements/$id")" || return
    [[ "$(jq -r .status <<<"$result")" == in-progress ]] || break
    sleep 3
  done
  printf '%s' "$result"
}

# reach_from_russia <address> <port>: HTTPS from the fixed networks; the measurement's ID and the networks where no
# probe got an answer, by name. The 1.8 KB request takes two segments, like a client's hybrid ClientHello, which some
# providers cut after the first (XTLS/Xray-core#7598).
reach_from_russia() {
  globalping "$(jq -nc --arg target "$1" --argjson port "$2" --argjson networks "$watch_networks" '{
    type: "http", target: $target, locations: ($networks | keys | map({magic: ("AS" + .), limit: 2})),
    measurementOptions: {protocol: "HTTPS", port: $port, request: {method: "GET", path: ("/" + "a" * 1800)}}}')" |
    jq -c --argjson networks "$watch_networks" '{id, closed: ([.results[]
      | {asn: (.probe.asn | tostring), ok: (.result.status == "finished")}] | group_by(.asn)
      | map(select(all(.[]; .ok | not)) | $networks[.[0].asn] // ("AS" + .[0].asn)))}'
}

# ping_from_russia <address> <measurement>: ICMP from that measurement's probes; the median round trip and loss over
# the probes that got any answer, as the HTTPS check already names the networks that get none.
ping_from_russia() {
  globalping "$(jq -nc --arg target "$1" --arg probes "$2" \
    '{type: "ping", target: $target, locations: $probes, measurementOptions: {packets: 10}}')" |
    jq -c 'def median: sort | if length == 0 then null else (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2 end;
      [.results[].result.stats | select(.avg != null)] | {ms: (map(.avg) | median), loss: (map(.loss) | median)}'
}

# watch_logins: tells the admins of every login to the panel as the panel logs it, from where and whether it passed.
# The wording is 3x-ui v3.11.0's (internal/web/controller/index.go): a new panel version is checked against it.
watch_logins() {
  local line text pattern='(logged in successfully|failed login):.*IP="([^"]*)"'
  journalctl -u x-ui -f -n 0 -o cat | while read -r line; do
    [[ "$line" =~ $pattern ]] || continue
    text="🔑 Вход в панель"
    [[ "${BASH_REMATCH[1]}" != failed* ]] || text="🚫 Неудачный вход в панель"
    tell_admins "$(api POST setting/all)" "$text · ${BASH_REMATCH[2]}" || :
  done
}

# admins <settings>: the chats of the panel's Telegram admins. tgBotChatId is "chat[:topic],…"; a topic is the panel
# bot's, so the invite bot writes to the chat itself.
admins() { jq -r '.tgBotChatId // "" | split(",")[] | split(":")[0] | gsub(" "; "")' <<<"$1"; }

# tell_admins <settings> <text>: the message to every admin; fails only when no admin got it, so an admin who blocked
# the bot holds back neither the others nor the stored state.
tell_admins() {
  local admin sent=1
  for admin in $(admins "$1"); do
    reply "$admin" "$2" --data-urlencode parse_mode=HTML && sent=0
  done
  return "$sent"
}
