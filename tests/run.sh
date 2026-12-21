#!/usr/bin/env bash
# The hourly watch, a bridge's exit outbound and exit check, and share-address against canned answers of the panel,
# Globalping, Red Atlas and the register. CI runs it on Debian 12, whose bash 5.2 and jq 1.6 the head has.
set -euo pipefail
trap 'echo "tests/run.sh: failed at line $LINENO" >&2' ERR

root="$(dirname "$(dirname "$(readlink -f "$0")")")"
for lib in system panel monitor head invite watch; do
  # shellcheck source=/dev/null
  source "$root/lib/$lib.sh"
done
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# equal <what> <expected> <actual>
equal() {
  [[ "$2" != "$3" ]] || return 0
  printf '%s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3" >&2
  exit 1
}

load_panel() { :; }
sleep() { :; }
date() { echo 12; }
# The blocklists answer their test address; SpamCop lists de02's.
getent() { [[ "$2" == 2.0.0.127.* || "$2" == 5.113.0.203.bl.spamcop.net ]]; }
send_message() {
  echo "$2" >>"$work/told"
  printf '%s' "$3" >"$work/text"
}

# The canned answers are named apart from the locals of the functions that ask for them, which a stub would read.
INVITE_BOT_TOKEN=token
panel=https://head.example.com:2053/secret
panel_settings='{"subPort":2096,"tgBotChatId":"100, 200:5"}'
panel_clients='[
  {"email":"anna","group":"users","inboundIds":[1,2,3],"enable":true,"expiryTime":1768478400000},
  {"email":"boris","group":"users","inboundIds":[1,2,3],"enable":false,"expiryTime":0},
  {"email":"admin","group":"","inboundIds":[],"enable":true,"expiryTime":0}]'
panel_inbounds='[
  {"id":1,"enable":true,"nodeId":7,"shareAddr":"203.0.113.5",
    "streamSettings":{"realitySettings":{"serverNames":["de.example.com"]}}},
  {"id":2,"enable":true,"nodeId":7,"shareAddr":"203.0.113.5",
    "streamSettings":{"tlsSettings":{"serverName":"de.example.com"}}},
  {"id":3,"enable":true,"nodeId":8,"shareAddr":"203.0.113.9",
    "streamSettings":{"realitySettings":{"serverNames":["cdn.nl.example.org"]}}}]'
panel_nodes='[{"id":7,"name":"de02","address":"de.example.com","enable":true,"status":"online","xrayState":"running"},
  {"id":8,"name":"nl02","address":"nl.example.net","enable":true,"status":"offline","xrayState":"running"}]'
exit_answer=""
atlas_down=""

# api: the panel. An inbound update and an exit probe are written down as they were asked.
api() {
  case "$1 $2" in
    "POST setting/all") echo "$panel_settings" ;;
    "GET clients/list") echo "$panel_clients" ;;
    "GET inbounds/list") echo "$panel_inbounds" ;;
    "GET nodes/list") echo "$panel_nodes" ;;
    "POST clients/onlines") echo '["anna"]' ;;
    "GET server/status") echo '{"mem":{"current":1,"total":4},"disk":{"current":1,"total":2}}' ;;
    "POST inbounds/update/"*) echo "$2 $(cat)" >>"$work/updates" ;;
    "POST xray/update") echo "${4#xraySetting=}" >"$work/xray" ;;
    "POST xray/") echo '"{\"xraySetting\":{\"outbounds\":[{\"tag\":\"exit\"},{\"tag\":\"direct\"}]}}"' ;;
    "POST xray/testOutbound")
      printf '%s\n' "$4" "$6" >"$work/probe"
      echo "$exit_answer"
      ;;
    *)
      echo "unexpected panel call: $*" >&2
      return 1
      ;;
  esac
}

# curl: Globalping, Red Atlas and the register. A measurement is still running the first time it is looked at.
curl() {
  local url="${!#}" id
  case "$url" in
    https://api.globalping.io/v1/measurements)
      while [[ "$1" != --data-binary ]]; do shift; done
      echo "$2" >>"$work/measurements"
      jq -c '{id: "\(.type)-\(.target)"}' <<<"$2"
      ;;
    https://api.globalping.io/v1/measurements/*)
      id="${url##*/}"
      if [[ ! -e "$work/seen-$id" ]]; then
        : >"$work/seen-$id"
        echo '{"status":"in-progress"}'
      elif [[ "$id" == http-* ]]; then
        echo "{\"id\":\"$id\",\"status\":\"finished\",\"results\":[
          {\"probe\":{\"asn\":12389},\"result\":{\"status\":\"finished\"}},
          {\"probe\":{\"asn\":8359},\"result\":{\"status\":\"finished\"}},
          {\"probe\":{\"asn\":8359},\"result\":{\"status\":\"failed\"}},
          {\"probe\":{\"asn\":3216},\"result\":{\"status\":\"failed\"}},
          {\"probe\":{\"asn\":99999},\"result\":{\"status\":\"failed\"}}]}"
      else
        echo '{"status":"finished","results":[{"result":{"stats":{"avg":10,"loss":0}}},
          {"result":{"stats":{"avg":15,"loss":10}}},{"result":{"stats":{"avg":null,"loss":100}}}]}'
      fi
      ;;
    https://atlas.redline.ac/api/v1/ip/203.0.113.5) echo '{"subnet":{"net":"203.0.113.0","status":"partial","hoster_id":"h1"}}' ;;
    # The stream is served once; the next connect fails, which ends stream_atlas.
    "https://atlas.redline.ac/api/v1/stream?hoster=h1")
      [[ ! -e "$work/streamed" ]] || return 22
      : >"$work/streamed"
      printf '%s\n' "$atlas_stream"
      ;;
    https://atlas.redline.ac/api/v1/ip/203.0.113.9) [[ -z "$atlas_down" ]] && echo '{"subnet":null}' ;;
    https://atlas.redline.ac/api/v1/hosters)
      echo '{"hosters":[{"id":"h2","name":"Other","cut":{"has_cut":false}},{"id":"h1","name":"Hoster One",
        "cut":{"has_cut":true,"nets":[{"operator":"МТС","cut":2},{"operator":"МегаФон","cut":0}]}}]}'
      ;;
    "$watch_register") printf '%s\n' domain:other.test domain:example.org domain:de.example.com.evil ;;
    "https://speed.cloudflare.com/__down?bytes=1048576") echo 1250000 ;;
    https://head.example.com:2096/sub/w1) printf '%s' "$links" | base64 -w0 ;;
    https://chatgpt.com/cdn-cgi/trace) printf 'ip=203.0.113.5\nloc=NL\n' ;;
    https://claude.ai/cdn-cgi/trace) printf 'ip=203.0.113.5\nloc=RU\n' ;;
    https://www.youtube.com/premium) echo '<p>YouTube Premium is not available in your country.</p>' ;;
    "https://www.google.com/search?q=test") printf 'HTTP/2 302\nlocation: https://www.google.com/sorry/index?continue=x\n' ;;
    *)
      echo "unexpected request: $url" >&2
      return 1
      ;;
  esac
}

# The hourly watch: every fact, the requests to Globalping, and the admins told once per change.
watch_state="$work/state"
closed='"closed":["Билайн","AS99999"]'
expected='[{"kind":"exit","node":"de02",'"$closed"',"lossy":true,"hoster":"h1","services":null,"dnsbl":["bl.spamcop.net"],"foreign_sni":[],'
expected+='"now":{"ms":12.5,"loss":5,"down":null,"atlas":"partial","mbps":null}}'
expected+=',{"kind":"exit","node":"nl02",'"$closed"',"lossy":true,"hoster":null,"services":null,"dnsbl":[],"foreign_sni":["cdn.nl.example.org"],'
expected+='"now":{"ms":12.5,"loss":5,"down":"нет связи с панелью","atlas":null,"mbps":null}},{"kind":"subscription",'"$closed"'}'
expected+=',{"kind":"mobile","hosters":[{"name":"Hoster One","cut":["МТС"]}]}'
expected+=',{"kind":"register","listed":["example.org"]}'
expected+=',{"kind":"panel","ends":["anna до 15.01"],"off":["boris"],"now":{"online":1,"ram":25,"disk":50}}]'

watch_check
equal "the facts" "$expected" "$picture_facts"
equal "the state" "$(jq -c 'map(del(.now))' <<<"$expected")" "$(<"$watch_state")"
equal "the admins told" $'100\n200' "$(<"$work/told")"
equal "the picture's lines" 7 "$(picture_text | wc -l)"
[[ "$(picture_text)" == *"<b>de02</b> · закрыт: Билайн, AS99999 · пинг 13 мс · потери 5% · Red Atlas: не из всех сетей"* ]] ||
  equal "the picture" "de02 closed on Beeline with its ping, loss and Red Atlas verdict" "$(picture_text)"
equal "the reach request" '["http","203.0.113.5","HTTPS",443,10,{"magic":"AS12389","limit":2},1801]' \
  "$(sed -n 1p "$work/measurements" | jq -c '[.type, .target, .measurementOptions.protocol, .measurementOptions.port,
    (.locations | length), .locations[0], (.measurementOptions.request.path | length)]')"
equal "the ping request" \
  '{"type":"ping","target":"203.0.113.5","locations":"http-203.0.113.5","measurementOptions":{"packets":10}}' \
  "$(sed -n 2p "$work/measurements")"
equal "the subscription request" '["head.example.com",2096]' \
  "$(sed -n 5p "$work/measurements" | jq -c '[.target, .measurementOptions.port]')"

watch_check
equal "nothing told without a change" $'100\n200' "$(<"$work/told")"

atlas_down=1
watch_check
equal "nothing told with a source down" $'100\n200' "$(<"$work/told")"
equal "the exit not checked" '{"kind":"exit","node":"nl02","failed":true}' "$(jq -c '.[1]' <<<"$picture_facts")"
equal "the state kept" "$(jq -c 'map(del(.now))' <<<"$expected")" "$(<"$watch_state")"

# The node watch: one message when a node goes down, none while nothing changes, one when it comes back.
nodes_state="$work/nodes"
watch_nodes
equal "the node down" "🔴 <b>nl02</b> · нет связи с панелью" "$(<"$work/text")"
watch_nodes
equal "nothing told without a change" 4 "$(wc -l <"$work/told")"
panel_nodes='[{"id":7,"name":"de02","enable":true,"status":"online","xrayState":"stopped","xrayError":""},
  {"id":8,"name":"nl02","enable":true,"status":"online","xrayState":"running"}]'
watch_nodes
equal "the node back, another's Xray stopped" $'🔴 <b>de02</b> · Xray: stopped\n🟢 <b>nl02</b> · снова на связи' \
  "$(<"$work/text")"
panel_nodes='[{"id":7,"name":"de02","enable":false,"status":"online","xrayState":"stopped","xrayError":""},
  {"id":8,"name":"nl02","enable":true,"status":"online","xrayState":"running"}]'
watch_nodes
equal "a troubled node disabled is not told as back" 6 "$(wc -l <"$work/told")"

# The watch's links: one VLESS TCP REALITY link lost Vision and accepts any certificate, the XHTTP and Hysteria2 ones
# are sound.
panel_settings='{"subPort":2096,"subPath":"/sub/","tgBotChatId":"100, 200:5"}'
links='vless://u@203.0.113.5:443?type=tcp&security=reality&pbk=K&sid=S&fp=firefox&flow=xtls-rprx-vision&sni=a#one
vless://u@203.0.113.9:443?type=tcp&security=reality&pbk=K&sid=S&fp=firefox&allowInsecure=1#two
vless://u@203.0.113.5:11849?type=xhttp&security=reality&pbk=K&sid=S&fp=firefox#three
hysteria2://p@203.0.113.5:11274?security=tls&sni=a#four'
set_subscription_base head.example.com "$panel_settings"
equal "the links" '{"kind":"links","problems":["203.0.113.9:443: принимает чужой сертификат","203.0.113.9:443: нет Vision"]}' \
  "$(links_fact w1)"

# What services make of an exit, through the watch's client: Claude refuses Russia, YouTube Premium is not sold there,
# Google asks a captcha; an exit without a VLESS REALITY TCP inbound is not asked.
expected='{"services":{"ChatGPT":true,"Claude":false,"YouTube Premium":false,"поиск Google":false},"mbps":10}'
equal "the services" "$expected" "$(services_through 1080)"
equal "no REALITY to reach it by" '{}' "$(exit_services '{"address":"203.0.113.9","reality":null}' uuid)"

# The Red Atlas watch: a confirmed change of an exit's subnet is told at once, another subnet's change, a summary and
# fresh checks are not.
atlas_stream='event: summary
data: {"ts":1,"open":5}
event: checks
data: {"net":"203.0.113.0","ok":1}
event: change
data: {"net":"198.51.100.0","was_text":"a","status_text":"b"}
event: change
data: {"net":"203.0.113.0","was_text":"Открывается из России","status_text":"Закрыты отдельные адреса"}'
: >"$work/told"
stream_atlas h1 '[{"net":"203.0.113.0","hoster":"h1","node":"de02"}]' || :
equal "the subnet's change" "🛰 <b>de02</b> · Red Atlas: Открывается из России → Закрыты отдельные адреса" "$(<"$work/text")"
equal "told once to each admin" 2 "$(wc -l <"$work/told")"

# A bridge's exit outbound from the exit's link; an empty fingerprint falls back to firefox.
expected='{"tag":"exit","protocol":"vless","settings":{"vnext":[{"address":"203.0.113.7","port":443,"users":['
expected+='{"id":"11111111-2222-3333-4444-555555555555","encryption":"none","flow":"xtls-rprx-vision"}]}]},'
expected+='"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"de.example.com",'
expected+='"fingerprint":"firefox","publicKey":"KEY","shortId":"abcd","spiderX":"/"}}}'
configure_bridge "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?type=tcp&security=reality&pbk=KEY&fp=\
&sni=de.example.com&sid=abcd&spx=%2F&flow=xtls-rprx-vision#exit"
equal "the exit outbound" "$expected" "$(jq -c '.outbounds[0]' "$work/xray")"

# A bridge's exit check: silent while the exit answers, one message when that changes.
exit_state="$work/exit"
TELEGRAM_BOT_TOKEN=token
TELEGRAM_CHAT_ID=1
exit_answer='{"success":true,"delay":42}'
: >"$work/told"
check_exit
equal "the exit probe" $'outbound={"tag":"exit"}\nallOutbounds=[{"tag":"exit"},{"tag":"direct"}]' "$(<"$work/probe")"
[[ ! -e "$exit_state" && ! -s "$work/told" ]] ||
  equal "an exit that answers" "no state and no message" "a state or a message"
exit_answer='{"success":false,"error":"timeout"}'
check_exit
equal "the exit's state" down "$(<"$exit_state")"
equal "the exit's chat" 1 "$(<"$work/told")"
[[ "$(<"$work/text")" == *" $(hostname -s): the exit does not answer (timeout)" ]] ||
  equal "the exit's message" "the exit does not answer (timeout)" "$(<"$work/text")"
exit_answer='{"success":true,"delay":42}'
check_exit
equal "the exit's state" up "$(<"$exit_state")"
[[ "$(<"$work/text")" == *" $(hostname -s): the exit answers again (42 ms)" ]] ||
  equal "the exit's message" "the exit answers again (42 ms)" "$(<"$work/text")"

# share-address: every inbound on the old address, one without a remark too.
panel_inbounds='[{"id":4,"remark":"A","shareAddr":"203.0.113.5"},{"id":5,"remark":"","shareAddr":"203.0.113.5"},
  {"id":6,"remark":"C","shareAddr":"203.0.113.6"}]'
equal "share-address" $'inbound 4 (A): 203.0.113.5 -> 203.0.113.8\ninbound 5 (): 203.0.113.5 -> 203.0.113.8' \
  "$(share_address 203.0.113.5 203.0.113.8)"
expected='inbounds/update/4 {"id":4,"remark":"A","shareAddr":"203.0.113.8"}'
expected+=$'\n''inbounds/update/5 {"id":5,"remark":"","shareAddr":"203.0.113.8"}'
equal "the inbounds moved" "$expected" "$(<"$work/updates")"

echo ok
