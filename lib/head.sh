# Head: the nodes that carry the people's traffic and the client group that gets every one of them. A node joins with
# one command, which puts its inbounds first in every subscription and attaches the group; it leaves the same way.
# Which inbounds are shared is read from the panel each time, never written down.

# The people's client group: its members are on every shared inbound, and the invite bot puts new clients in it.
users_group=users

# shared_inbounds: from the panel's clients on stdin, the inbound IDs every member of the group is on, as a JSON array.
# A member detached from everything is left out, or one such client would empty the set for everyone.
shared_inbounds() {
  jq -c --arg group "$users_group" '[.[] | select(.group == $group) | .inboundIds | select(length > 0)] as $sets
    | [($sets[0] // [])[] | select(. as $id | all($sets[]; index($id)))]'
}

# add_member <email> <telegram id>: a client in the people's group on every shared inbound; prints its subscription ID.
add_member() {
  local sub_id inbounds
  inbounds="$(api GET clients/list | shared_inbounds)" && [[ "$inbounds" != "[]" ]] || return 1
  sub_id="$(openssl rand -hex 8)"
  # Vision is what the VLESS TCP inbound needs; the panel keeps it off XHTTP and Hysteria2 per inbound.
  jq -nc --arg email "$1" --arg sub_id "$sub_id" --argjson tg_id "$2" \
    --arg group "$users_group" --argjson inbounds "$inbounds" '{
    client: {
      email: $email, subId: $sub_id, flow: "xtls-rprx-vision", enable: true, limitIp: 0, totalGB: 0,
      expiryTime: 0, tgId: $tg_id, group: $group, comment: "", reset: 0
    },
    inboundIds: $inbounds
  }' | api POST clients/add -H 'Content-Type: application/json' --data-binary @- >/dev/null && echo "$sub_id"
}

# join_node: attaches the node whose /etc/x-ui/install-result.env arrives on stdin (installed with HEAD_IP): its
# inbounds hand out the node's address and come first in every subscription, and every member of the group gets
# them. On a head with no group yet, the installer's client becomes its first member.
join_node() {
  local node_env node_url node_token rest host port base address expected node_id all inbounds new_ids clients emails
  load_panel
  node_env="$(cat)"
  node_url="$(sed -n 's/^XUI_ACCESS_URL=//p' <<<"$node_env")"
  node_token="$(sed -n 's/^XUI_API_TOKEN=//p' <<<"$node_env")"
  [[ -n "$node_url" && -n "$node_token" ]] || die "Pipe the node's /etc/x-ui/install-result.env into join-node."
  rest="${node_url#https://}"
  host="${rest%%:*}" rest="${rest#*:}"
  port="${rest%%/*}" base="/${rest#*/}"
  address="$(resolve_ipv4 "$host")" || die "$host does not resolve."
  # A second join would add the node twice and shift the others' order again.
  ! api GET nodes/list | jq -e --arg name "${host%%.*}" 'any(.[]; .name == $name)' >/dev/null ||
    die "Node ${host%%.*} is on the head already: drop-node it first."
  expected="$(panel="${node_url%/}" XUI_API_TOKEN="$node_token" api GET inbounds/list | jq length)"
  log "Node ${host%%.*} ($address), $expected inbounds"
  node_id="$(jq -nc --arg name "${host%%.*}" --arg host "$host" --argjson port "$port" --arg base "${base%/}/" \
    --arg token "$node_token" '{
    name: $name, remark: $name, scheme: "https", address: $host, port: $port, basePath: $base, apiToken: $token,
    enable: true, tlsVerifyMode: "verify", inboundSyncMode: "all"
  }' | api POST nodes/add -H 'Content-Type: application/json' --data-binary @- | jq -r .id)"
  # The head adopts the node's inbounds on its next sync.
  for _ in {1..30}; do
    all="$(api GET inbounds/list)"
    inbounds="$(jq -c --argjson node "$node_id" --argjson expected "$expected" \
      '[.[] | select(.nodeId == $node)] | select(length >= $expected)' <<<"$all")"
    [[ -z "$inbounds" ]] || break
    sleep 2
  done
  [[ -n "$inbounds" ]] || die "The head has not adopted the node's inbounds."
  new_ids="$(jq -c 'map(.id)' <<<"$inbounds")"
  clients="$(api GET clients/list)"
  jq -r --argjson ids "$(shared_inbounds <<<"$clients")" --argjson by "$expected" \
    '.[] | select(.id | IN($ids[])) | "\(.id) \(.subSortIndex + $by)"' <<<"$all" |
    while read -r id rank; do
      api POST "inbounds/$id/subSortIndex" -H 'Content-Type: application/json' --data "{\"subSortIndex\":$rank}" >/dev/null
    done
  # XHTTP first: its few long connections pass where Vision's connection per request gets frozen; Hysteria2 last, as
  # mobile networks drop UDP. The head's copy hands out the node's IP: a domain makes TUN clients resolve it through
  # the tunnel they are building.
  jq -r --arg address "$address" 'sort_by({xhttp: 1, tcp: 2, hysteria: 3}[.streamSettings.network] // 4) | to_entries[]
    | .value + {shareAddrStrategy: "custom", shareAddr: $address, subSortIndex: (.key + 1)} | del(.clientStats)
    | "\(.id)\t\(.)"' <<<"$inbounds" |
    while IFS=$'\t' read -r id inbound; do
      api POST "inbounds/update/$id" -H 'Content-Type: application/json' --data-binary @- <<<"$inbound" >/dev/null
    done
  emails="$(jq -c --arg group "$users_group" '[.[] | select(.group == $group) | .email]' <<<"$clients")"
  if [[ "$emails" == "[]" ]]; then
    jq -nc --arg email "$installer_client" --arg group "$users_group" '{emails: [$email], group: $group}' |
      api POST clients/groups/bulkAdd -H 'Content-Type: application/json' --data-binary @- >/dev/null
    log "Joined: inbounds $new_ids first in the subscriptions, $installer_client is the group's first member"
  else
    jq -nc --argjson emails "$emails" --argjson ids "$new_ids" '{emails: $emails, inboundIds: $ids}' |
      api POST clients/bulkAttach -H 'Content-Type: application/json' --data-binary @- >/dev/null
    # The installer's client only proved the node works; people come from the group.
    api POST "clients/$installer_client/detach" -H 'Content-Type: application/json' --data "{\"inboundIds\":$new_ids}" >/dev/null
    [[ "$(api GET "clients/get/$installer_client" | jq -c .inboundIds)" != "[]" ]] ||
      api POST "clients/del/$installer_client" >/dev/null
    log "Joined: inbounds $new_ids first in the subscriptions, $(jq length <<<"$emails") clients attached"
  fi
  # The watch's Red Atlas stream follows the exits' subnets.
  systemctl try-restart vpn-atlas-events.service
}

# drop_node <name>: removes the node and its inbounds from the head; the clients keep their other inbounds.
drop_node() {
  local name="$1" node_id
  load_panel
  node_id="$(api GET nodes/list | jq -r --arg name "$name" '.[] | select(.name == $name) | .id')"
  [[ -n "$node_id" ]] || die "The head has no node $name."
  api GET inbounds/list | jq -c --argjson node "$node_id" '{ids: [.[] | select(.nodeId == $node) | .id]}' |
    api POST inbounds/bulkDel -H 'Content-Type: application/json' --data-binary @- >/dev/null
  api POST "nodes/del/$node_id" >/dev/null
  systemctl try-restart vpn-atlas-events.service
  log "Node $name and its inbounds are off the head"
}
