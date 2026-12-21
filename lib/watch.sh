# Watch on the head, for the admins only, through the invite bot: the panel's own Telegram bot is turned off, so the
# admins have one bot. Every hour each shared exit is reached from Russian home networks the way a client reaches it
# and pinged from them, looked up in Red Atlas and in the panel's node list; the subscription server is reached too,
# Red Atlas tells whether the exits' hosters are cut on mobile networks, the register is searched for the exits'
# domains, and the panel tells whose subscription ends or is off. The admins hear when that picture changes; every
# morning they get it anyway with the hoster table and the panel's database. A node the panel loses or whose Xray
# stops reaches them within a minute, Red Atlas's confirmed change of an exit's subnet as it happens, and logins to the
# panel as the panel logs them.

watch_state=/var/lib/vpn-watch/exits
nodes_state=/var/lib/vpn-watch/nodes
# trouble: what is wrong with a node as the panel sees it, null when nothing is.
node_trouble='def trouble: . as $node | if $node.status != "online" then "нет связи с панелью"
  elif $node.xrayState != "running" then "Xray: " + (($node.xrayError // "") | if . == "" then $node.xrayState else . end)
  else null end;'
# Fixed home networks by ASN, with the name the messages use, so an hour compares with the last one: every Russian
# home network Globalping has probes in among the federal providers and in St Petersburg (Dom.ru's two, SkyNet,
# Citytelecom). It has none on mobile networks, MegaFon, T2 or Yota.
watch_networks='{"25513":"МГТС","12418":"Quantum","3216":"Билайн","8359":"МТС","12389":"Ростелеком","24955":"Уфанет","41733":"Дом.ру СПб","51570":"Дом.ру СПб-2","35807":"SkyNet","28762":"Ситителеком"}'
watch_register=https://github.com/runetfreedom/russia-blocked-geosite/releases/latest/download/ru-blocked.txt
atlas_api=https://atlas.redline.ac/api/v1
# The client the watch reaches the exits as, and how it introduces itself to the services it asks about them.
watch_client=watch
watch_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
# Countries OpenAI and Anthropic do not serve.
watch_unserved='RU BY CN HK IR KP SY CU'
# Spam blocklists that answer the head's resolver, which Spamhaus refuses as a public one; services meet an address on
# them with captchas and refusals.
watch_dnsbls='b.barracudacentral.org bl.spamcop.net dnsbl-1.uceprotect.net psbl.surriel.com'

# install_watch: the hourly check with the morning report, the node, Red Atlas and login watches, then the panel's own
# bot goes off.
install_watch() {
  require_root
  [[ -s "$invite_env" ]] || die "Install the invite bot first: the watch writes through it."
  load_panel
  log "Hourly check with the morning report, node, Red Atlas and login watches through the invite bot"
  schedule vpn-watch watch-check "Check the VPN from Russia every hour, report every morning" \
    $'OnCalendar=hourly\nPersistent=true' "$invite_env"
  schedule vpn-nodes watch-nodes "Tell the admins when a node goes down or comes back" \
    $'OnBootSec=1min\nOnUnitActiveSec=1min\nAccuracySec=5s' "$invite_env"
  daemon vpn-panel-logins watch-logins "Tell the admins of every login to the panel" "$invite_env"
  daemon vpn-atlas-events watch-atlas "Tell the admins when Red Atlas confirms a change of an exit's subnet" "$invite_env"
  # The watch reaches each exit as a client of its own, in the people's group so every new node serves it too.
  api GET "clients/get/$watch_client" >/dev/null 2>&1 || add_member "$watch_client" 0 >/dev/null
  # tgBotChatId stays: it names the admins the invite bot writes to.
  update_settings '.tgBotEnable = false' >/dev/null
  api POST setting/restartPanel >/dev/null
}

# watch_check: the picture every hour. At 09:00 Moscow time it goes out as the morning report; otherwise only when it
# differs from the last one told, and a source down skips the hour. The state is kept only once a message went out, so
# a failed one goes out again the next hour.
watch_check() {
  local settings state previous="" complete=1
  load_panel
  settings="$(api POST setting/all)"
  picture "$settings" || complete=0
  state="$(jq -c 'map(del(.now))' <<<"$picture_facts")"
  [[ ! -s "$watch_state" ]] || previous="$(<"$watch_state")"
  if [[ "$(TZ=Europe/Moscow date +%H)" == 09 ]]; then
    morning_report "$settings" || return 0
  else
    ((complete)) && [[ "$state" != "$previous" ]] || return 0
    tell_admins "$settings" "🔔 <b>VPN изменился</b>"$'\n'"$(picture_text)" || return 0
  fi
  ((complete)) || return 0
  store "$watch_state" "$state"
}

# watch_nodes: what is wrong with each node, told when that changes. The panel looks every 5 s but tells only its own
# Telegram bot, which is off, and its web page's socket, which takes a login; so this asks it every minute. The state
# holds every enabled node with its trouble or null, so a node that is disabled or dropped is not told as back.
watch_nodes() {
  local state previous="[]" text
  load_panel
  state="$(api GET nodes/list | jq -c "$node_trouble"' [.[] | select(.enable) | {name, trouble: trouble}]')"
  [[ ! -s "$nodes_state" ]] || previous="$(<"$nodes_state")"
  [[ "$state" != "$previous" ]] || return 0
  text="$(jq -rn --argjson now "$state" --argjson was "$previous" '
    [($now[] | select(.trouble and (IN($was[]) | not)) | "🔴 <b>\(.name | @html)</b> · \(.trouble | @html)"),
      ($now[] | select(.trouble == null) | .name as $name | select(any($was[]; .name == $name and .trouble != null))
        | "🟢 <b>\(.name | @html)</b> · снова на связи")]
    | join("\n")')"
  [[ -z "$text" ]] || tell_admins "$(api POST setting/all)" "$text" || return 0
  store "$nodes_state" "$state"
}

# morning_report <settings>: the picture and the hoster table, then the panel's database as a file.
morning_report() {
  local table folder files admin
  table="$(git -C "$root" remote get-url origin)"
  tell_admins "$1" "☀️ <b>Сводка VPN</b>"$'\n'"$(picture_text)"$'\n'"📊 <a href=\"${table%.git}/releases/latest\">Хостеры NL/DE</a>" ||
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
  local clients exits unchecked exit address uuid="" sub_id="" failed=0
  if ! clients="$(api GET clients/list)" || ! exits="$(shared_exits "$clients")"; then
    picture_facts='[{"kind":"panel","failed":true}]'
    return 1
  fi
  picture_facts=""
  set_subscription_base "$(panel_host)" "$1"
  # The watch's own client: its UUID reaches the exits, its subscription's links are checked.
  read -r uuid sub_id < <(jq -r --arg email "$watch_client" '.[] | select(.email == $email) | "\(.uuid) \(.subId)"' \
    <<<"$clients") || :
  # One row per exit: its failed fact, the exit and its address, which every check of the exit starts from.
  while IFS=$'\t' read -r unchecked exit address; do
    add_fact "$unchecked" exit_fact "$exit" "$address" "$uuid"
  done < <(jq -r '.[] | "\({kind: "exit", node, failed: true})\t\(.)\t\(.address)"' <<<"$exits")
  add_fact '{"kind":"subscription","failed":true}' subscription_fact
  [[ -z "$sub_id" ]] || add_fact '{"kind":"links","failed":true}' links_fact "$sub_id"
  add_fact '{"kind":"mobile","failed":true}' mobile_fact "[$picture_facts]"
  add_fact '{"kind":"register","failed":true}' register_fact "$exits"
  add_fact '{"kind":"panel","failed":true}' panel_fact "$clients"
  picture_facts="[$picture_facts]"
  return "$failed"
}

# add_fact <failed fact> <command…>: appends the command's fact to the calling picture's facts, or the failed fact and
# marks the picture failed. A command that prints nothing has no fact either.
add_fact() {
  local fact
  if ! fact="$("${@:2}")" || [[ -z "$fact" ]]; then
    fact="$1"
    failed=1
  fi
  picture_facts+="${picture_facts:+,}$fact"
}

# exit_fact <exit> <address> [client uuid]: the exit reached and pinged from the fixed networks, with Red Atlas's verdict on its
# subnet, and what services make of it through the watch's client; the services count as a change. Loss counts as a
# change when it is the median, so most networks see it; the node's trouble is told by watch_nodes and Red Atlas's
# verdict by watch_atlas, so here they only explain the line.
exit_fact() {
  local reach ping services='{}' dnsbl atlas
  reach="$(reach_from_russia "$2" 443)" && ping="$(ping_from_russia "$2" "$reach")" || return
  [[ -z "$3" ]] || services="$(exit_services "$1" "$3")"
  dnsbl="$(dnsbl_of "$2")"
  atlas="$(atlas_subnet "$2")" || return
  jq -nc --argjson exit "$1" --argjson reach "$reach" --argjson ping "$ping" --argjson services "$services" \
      --argjson dnsbl "$dnsbl" --argjson atlas "$atlas" '($atlas // {}) as $atlas
      | {kind: "exit", node: $exit.node, closed: $reach.closed, lossy: (($ping.loss // 0) > 0), hoster: $atlas.hoster_id,
        services: $services.services, dnsbl: $dnsbl, foreign_sni: $exit.foreign,
        now: {ms: $ping.ms, loss: $ping.loss, down: $exit.down, atlas: $atlas.status, mbps: $services.mbps}}'
}

# dnsbl_of <address>: the blocklists that list the address, as a JSON array; a list that does not list its own test
# address, 127.0.0.2, is not answering this run and is left out.
dnsbl_of() {
  local reversed zone listed=()
  reversed="$(awk -F. '{ print $4 "." $3 "." $2 "." $1 }' <<<"$1")"
  for zone in $watch_dnsbls; do
    getent ahostsv4 "2.0.0.127.$zone" >/dev/null || continue
    ! getent ahostsv4 "$reversed.$zone" >/dev/null || listed+=("$zone")
  done
  jq -nc '$ARGS.positional' --args "${listed[@]}"
}

# links_fact <subscription ID>: the links the watch's own subscription hands out, checked as a careful client would:
# VLESS REALITY carries a public key, a short ID and a fingerprint, over TCP it carries Vision, and no link accepts a
# certificate it cannot verify.
links_fact() {
  curl -fsSk -m 30 "$subscription_base$1" | base64 -d | jq -Rsc '
    [split("\n")[] | capture("^(?<scheme>[a-z0-9]+)://[^@]*@(?<host>[^?#]+)(\\?(?<query>[^#]*))?")
      | .params = ((.query // "") | split("&") | map(split("=") | {key: .[0], value: (.[1] // "")}) | from_entries)]
    | {kind: "links", problems: [.[] | . as $link | $link.params as $p
      | ((if ($p.allowInsecure // $p.insecure // "0") == "1" then "принимает чужой сертификат" else empty end),
        (if $link.scheme == "vless" and $p.security == "reality"
          then ("pbk", "sid", "fp") | select(($p[.] // "") == "") | "нет " + . else empty end),
        (if $link.scheme == "vless" and $p.security == "reality" and ($p.type // "tcp") == "tcp"
          and $p.flow != "xtls-rprx-vision" then "нет Vision" else empty end))
      | "\($link.host): \(.)"]}'
}

# exit_services <exit> <client uuid>: how services see the exit's address, through a client of the exit that the head
# runs for the checks; {} where the exit has no VLESS REALITY TCP inbound to reach it by.
exit_services() {
  local folder port pid
  jq -e .reality <<<"$1" >/dev/null || {
    echo '{}'
    return
  }
  folder="$(mktemp -d)" port="$(shuf -i 40000-49999 -n 1)"
  jq -n --argjson exit "$1" --arg uuid "$2" --argjson port "$port" '$exit.reality as $r | {
    log: {loglevel: "none"},
    inbounds: [{listen: "127.0.0.1", port: $port, protocol: "socks"}],
    outbounds: [{
      protocol: "vless",
      settings: {vnext: [{address: $exit.address, port: $r.port,
        users: [{id: $uuid, encryption: "none", flow: "xtls-rprx-vision"}]}]},
      streamSettings: {network: "tcp", security: "reality", realitySettings: {serverName: $r.serverName,
        fingerprint: $r.fingerprint, publicKey: $r.publicKey, shortId: $r.shortId, spiderX: "/"}}
    }]}' >"$folder/config.json"
  "$(xray_binary)" run -c "$folder/config.json" >/dev/null 2>&1 &
  pid=$!
  for _ in {1..20}; do
    ! ss -Hltn "sport = :$port" | grep -q . || break
    sleep 0.25
  done
  services_through "$port"
  kill "$pid" 2>/dev/null || :
  wait "$pid" 2>/dev/null || :
  rm -rf "$folder"
}

# services_through <port>: through the SOCKS proxy on the port, whether ChatGPT and Claude serve its country, YouTube
# Premium is sold there and Google searches without a captcha (HosterGuide's bench.sh checks), and the Mbit/s of a
# 1 MB download, which proves the tunnel carries bulk.
services_through() {
  local via=(-x "socks5h://127.0.0.1:$1" -A "$watch_agent" -sS --max-time 15) speed chatgpt claude premium search
  speed="$(curl "${via[@]}" -o /dev/null -w '%{speed_download}' 'https://speed.cloudflare.com/__down?bytes=1048576')" ||
    speed=""
  chatgpt="$(curl "${via[@]}" https://chatgpt.com/cdn-cgi/trace | sed -n 's/^loc=//p')" || chatgpt=""
  claude="$(curl "${via[@]}" https://claude.ai/cdn-cgi/trace | sed -n 's/^loc=//p')" || claude=""
  premium="$(curl "${via[@]}" -L -H 'Accept-Language: en' -b 'CONSENT=YES+cb.20220301-11-p0.en+FX+700' \
    https://www.youtube.com/premium)" || premium=""
  search="$(curl "${via[@]}" -I 'https://www.google.com/search?q=test')" || search=""
  jq -nc --arg speed "$speed" --arg chatgpt "$chatgpt" --arg claude "$claude" --arg unserved "$watch_unserved" \
    --argjson premium "$([[ -n "$premium" && "$premium" != *"Premium is not available in your country"* ]] && echo true || echo false)" \
    --argjson search "$([[ -n "$search" && "$search" != *sorry/index* ]] && echo true || echo false)" '
    def served: . != "" and (. as $c | $unserved | split(" ") | index($c) | not);
    {services: {ChatGPT: ($chatgpt | served), Claude: ($claude | served), "YouTube Premium": $premium,
      "поиск Google": $search},
     mbps: ($speed | if . == "" or . == "0" then null else tonumber * 8 / 1000000 | round end)}'
}

# subscription_fact: the subscription server reached from the fixed networks.
subscription_fact() {
  reach_from_russia "$(panel_host)" "$subscription_port" | jq -c '{kind: "subscription", closed}'
}

# mobile_fact <facts so far>: Red Atlas's 16 KB cut test of the exits' hosters from mobile networks, which Globalping
# has no probes on; the operators it cut on, or null.
mobile_fact() {
  curl -fsS -m 60 "$atlas_api/hosters" | jq -c --argjson facts "$1" '
    ($facts | map(.hoster // empty) | unique) as $ids
    | {kind: "mobile", hosters: [.hosters[] | select(.id | IN($ids[]))
      | {name, cut: (if .cut.has_cut then [.cut.nets[]? | select(.cut > 0) | .operator] | unique else null end)}]}'
}

# register_fact <exits>: the exits' domains the register lists. It blocks a domain and every name under it, and an
# exit's domain is the SNI of every handshake. The register is 1.6 MB of "domain:<name>" lines, searched as it
# downloads instead of being held in a variable.
register_fact() {
  local names
  names="$(jq -r '.[].domains[] | split(".") | range(length - 1) as $from | "domain:" + (.[$from:] | join("."))' \
    <<<"$1")"
  curl -fsSL -m 120 "$watch_register" | { grep -xF -e "$names" || :; } |
    jq -Rsc '{kind: "register", listed: (split("\n") | map(select(. != "") | ltrimstr("domain:")) | unique)}'
}

# panel_fact <clients>: the subscriptions with an end date or switched off, who is online, the head's memory and disk.
# The clients go in on stdin: the kernel caps one argument at 128 KB, and the list grows with every person.
panel_fact() {
  local online status
  online="$(api POST clients/onlines)" && status="$(api GET server/status)" || return
  TZ=Europe/Moscow jq -c --argjson online "$online" --argjson status "$status" '{kind: "panel",
    ends: [.[] | select(.enable and .expiryTime > 0) | "\(.email) до \(.expiryTime / 1000 | strflocaltime("%d.%m"))"],
    off: [.[] | select(.enable | not) | .email],
    now: {online: ($online | length), ram: ($status.mem.current * 100 / $status.mem.total | round),
      disk: ($status.disk.current * 100 / $status.disk.total | round)}}' <<<"$1"
}

# picture_text: picture_facts as one line per check in Telegram's HTML.
picture_text() {
  jq -r 'def names: map(@html) | join(", ");
    .[] | if .failed then
      "❔ " + {exit: "<b>\(.node | @html)</b>", subscription: "Подписка", links: "Ссылки", mobile: "Мобильные", register: "РКН",
        panel: "Панель"}[.kind] + " · не проверено"
    elif .kind == "exit" then
      if .now.down then "🔴 <b>\(.node | @html)</b> · \(.now.down | @html)"
      else
        (if .closed == [] then "🟢" else "🔴" end) + " <b>\(.node | @html)</b>"
        + (if .closed == [] then "" else " · закрыт: \(.closed | names)" end)
        + (if .now.ms then " · пинг \(.now.ms | round) мс" else "" end)
        + (if .lossy then " · потери \(.now.loss | round)%" else "" end)
        + ({partial: "не из всех сетей", mixed: "часть адресов закрыта", blocked: "заблокирован", down: "не работает"}
          [.now.atlas // ""] | if . then " · Red Atlas: \(.)" else "" end)
        + (if (.dnsbl // []) == [] then "" else " · в спам-листах: \(.dnsbl | names)" end)
        + (if (.foreign_sni // []) == [] then "" else " · ⚠️ чужой SNI: \(.foreign_sni | names)" end)
        + (if .services == null then ""
          elif .now.mbps == null then "\n   🚫 туннель с головы не возит трафик"
          else " · \(.now.mbps) Мбит/с"
            + ([.services | to_entries[] | select(.value | not) | .key | @html]
              | if . == [] then "" else "\n   🌍 не работает: " + join(", ") end) end)
      end
    elif .kind == "links" then
      "🔗 Ссылки " + (if .problems == [] then "✅" else "⚠️ \(.problems | names)" end)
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
# panel sees it, the SNI domains served there and those not under the node's own domain (Russia blocks the whole
# address of a server that shows another popular site's name), and how a client reaches it over VLESS REALITY TCP.
shared_exits() {
  api GET inbounds/list | jq -c --argjson ids "$(shared_inbounds <<<"$1")" --argjson nodes "$(api GET nodes/list)" \
    "$node_trouble"' [.[] | select(.enable and (.id | IN($ids[])))
    | (.nodeId as $id | [$nodes[] | select(.id == $id)] | first) as $node
    | {address: .shareAddr, node: ($node.name // "head"), own: $node.address, down: (if $node == null then null else $node | trouble end),
      domains: [.streamSettings | .realitySettings.serverNames[]?, (.tlsSettings.serverName // empty)],
      reality: (if .protocol == "vless" and .streamSettings.network == "tcp" and .streamSettings.security == "reality"
        then .port as $port | .streamSettings.realitySettings | {port: $port, serverName: .serverNames[0],
          fingerprint: .settings.fingerprint, publicKey: .settings.publicKey, shortId: .shortIds[0]}
        else null end)}]
    | group_by(.address) | map(.[0] + {domains: (map(.domains[]) | unique), reality: ([.[].reality | select(.)] | first)})
    | map(. + {foreign: (.own as $own | if $own == null then [] else ($own | split(".")[1:] | join(".")) as $parent
        | [.domains[] | select(. != $own and (endswith("." + $parent) | not))] end)})'
}

# globalping <measurement> <jq filter> [jq args]: runs a Globalping measurement and prints the filter's reading of it
# once it has finished; fails when it has not within two minutes. A measurement takes seconds, so the first look
# comes after a wait, and each look is one jq that reads the answer only when it is the final one.
globalping() {
  local id reading=""
  id="$(curl -fsS -m 30 -H 'Content-Type: application/json' --data-binary "$1" \
    https://api.globalping.io/v1/measurements | jq -r .id)" || return
  for _ in {1..40}; do
    sleep 3
    reading="$(curl -fsS -m 30 "https://api.globalping.io/v1/measurements/$id" |
      jq -c "${@:3}" "select(.status != \"in-progress\") | $2")" || return
    [[ -z "$reading" ]] || break
  done
  [[ -n "$reading" ]] && printf '%s' "$reading"
}

# reach_from_russia <address> <port>: HTTPS from the fixed networks; the measurement's ID and the networks where no
# probe got an answer, by name. The 1.8 KB request takes two segments, like a client's hybrid ClientHello, which some
# providers cut after the first (XTLS/Xray-core#7598).
reach_from_russia() {
  globalping "$(jq -nc --arg target "$1" --argjson port "$2" --argjson networks "$watch_networks" '{
    type: "http", target: $target, locations: ($networks | keys | map({magic: ("AS" + .), limit: 2})),
    measurementOptions: {protocol: "HTTPS", port: $port, request: {method: "GET", path: ("/" + "a" * 1800)}}}')" \
    '{id, closed: ([.results[] | {asn: (.probe.asn | tostring), ok: (.result.status == "finished")}] | group_by(.asn)
      | map(select(all(.[]; .ok | not)) | $networks[.[0].asn] // ("AS" + .[0].asn)))}' \
    --argjson networks "$watch_networks"
}

# ping_from_russia <address> <reach>: ICMP from the probes of that reach; the median round trip and loss over the
# probes that got any answer, as the HTTPS check already names the networks that get none.
ping_from_russia() {
  globalping "$(jq -c --arg target "$1" \
    '{type: "ping", target: $target, locations: .id, measurementOptions: {packets: 10}}' <<<"$2")" \
    'def median: sort | if length == 0 then null else (.[(length - 1) / 2 | floor] + .[length / 2 | floor]) / 2 end;
      [.results[].result.stats | select(.avg != null)] | {ms: (map(.avg) | median), loss: (map(.loss) | median)}'
}

# watch_atlas: Red Atlas's confirmed status changes of the exits' subnets as they happen, from its event stream for each
# exit's hoster; a stream Red Atlas closes is opened again at once, and one that fails, or Red Atlas not answering,
# ends the service, and systemd starts it again.
watch_atlas() {
  local subnets hosters hoster
  load_panel
  subnets="$(shared_exits "$(api GET clients/list)" | jq -r '.[] | "\(.address)\t\(.node)"' |
    while IFS=$'\t' read -r address node; do
      atlas_subnet "$address" | jq -c --arg node "$node" '. // empty | {net, hoster: .hoster_id, node: $node}' || exit
    done | jq -sc .)"
  hosters="$(jq -r 'map(.hoster) | unique[]' <<<"$subnets")"
  # No exit's subnet in Red Atlas: nothing to follow until join-node or drop-node restarts the service.
  [[ -n "$hosters" ]] || exec sleep infinity
  for hoster in $hosters; do
    stream_atlas "$hoster" "$subnets" &
  done
  wait -n
}

# atlas_subnet <address>: Red Atlas's record of the address's /24, with its status and hoster; null where it has none.
atlas_subnet() { curl -fsS -m 30 "$atlas_api/ip/$1" | jq -c .subnet; }

# stream_atlas <hoster> <subnets>: tells the admins of every change event for one of the subnets in the hoster's stream;
# only a change's data is read, the summaries and fresh checks between them are not. Red Atlas closes a stream every
# few minutes: a clean close is followed at once, a failed connect returns.
stream_atlas() {
  local line event="" text
  while :; do
    curl -fsSN "$atlas_api/stream?hoster=$1" | while read -r line; do
      case "$line" in
        "event: "*) event="${line#event: }" ;;
        "data: "*)
          [[ "$event" == change ]] || continue
          text="$(jq -r --argjson subnets "$2" '. as $e | first($subnets[] | select(.net == $e.net))
            | "🛰 <b>\(.node | @html)</b> · Red Atlas: \($e.was_text | @html) → \($e.status_text | @html)"' <<<"${line#data: }")"
          [[ -z "$text" ]] || tell_admins "$(api POST setting/all)" "$text" || :
          ;;
      esac
    done || return
  done
}

# watch_logins: tells the admins of every login to the panel as the panel logs it, from where and whether it passed.
# The wording is 3x-ui v3.11.0's (internal/web/controller/index.go): a new panel version is checked against it.
watch_logins() {
  local line text pattern='(logged in successfully|failed login):.*IP="([^"]*)"(, reason="([^"]*)")?(, blocked_until=)?'
  load_panel
  journalctl -u x-ui -f -n 0 -o cat | while read -r line; do
    [[ "$line" =~ $pattern ]] || continue
    # The panel locks an address out after a few failures and logs every try it then refuses: the lock was told.
    [[ "${BASH_REMATCH[4]}" != "too many failed attempts" ]] || continue
    text="🔑 Вход в панель"
    [[ "${BASH_REMATCH[1]}" != failed* ]] || text="🚫 Неудачный вход в панель"
    [[ -z "${BASH_REMATCH[5]}" ]] || text+=", адрес заблокирован панелью"
    # The address comes from request headers, so it is escaped for the message's HTML.
    tell_admins "$(api POST setting/all)" "$text · $(jq -rn --arg ip "${BASH_REMATCH[2]}" '$ip | @html')" || :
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
    send_message "$INVITE_BOT_TOKEN" "$admin" "$2" --data-urlencode parse_mode=HTML && sent=0
  done
  return "$sent"
}
