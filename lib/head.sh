# Head: the nodes that carry the people's traffic and the client group that gets every one of them. A node joins with
# one command, which puts its inbounds first in every subscription and attaches the group; it leaves the same way.
# Which inbounds are shared is read from the panel each time, never written down.

# The people's client group: its members are on every shared inbound, and the invite bot puts new clients in it.
users_group=users

# shared_inbounds: the inbound IDs every member of the group is on, as a JSON array.
shared_inbounds() {
  api GET clients/list | jq -c --arg group "$users_group" '[.[] | select(.group == $group) | .inboundIds]
    | if length == 0 then [] else reduce .[1:][] as $ids (.[0]; map(select(. as $id | $ids | index($id)))) end'
}

# join_node: attaches the node whose /etc/x-ui/install-result.env arrives on stdin (installed with HEAD_IP): its
# inbounds hand out the node's address, come first in every subscription, and every member of the group gets them.
join_node() {
  local node_env node_url node_token rest host port base address node_id expected inbounds new_ids others shift_by
  local id rank emails
  load_panel
  node_env="$(cat)"
  node_url="$(sed -n 's/^XUI_ACCESS_URL=//p' <<<"$node_env")"
  node_token="$(sed -n 's/^XUI_API_TOKEN=//p' <<<"$node_env")"
  [[ -n "$node_url" && -n "$node_token" ]] || die "Pipe the node's /etc/x-ui/install-result.env into join-node."
  rest="${node_url#https://}"
  host="${rest%%:*}" rest="${rest#*:}"
  port="${rest%%/*}" base="/${rest#*/}"
  address="$(getent ahostsv4 "$host" | awk 'NR == 1 { print $1 }')"
  [[ -n "$address" ]] || die "$host does not resolve."
  expected="$(curl -fsS -H "Authorization: Bearer $node_token" "${node_url%/}/panel/api/inbounds/list" | jq '.obj | length')"
  log "Node ${host%%.*} ($address), $expected inbounds"
  node_id="$(jq -nc --arg name "${host%%.*}" --arg host "$host" --argjson port "$port" --arg base "${base%/}/" \
    --arg token "$node_token" '{
    name: $name, remark: $name, scheme: "https", address: $host, port: $port, basePath: $base, apiToken: $token,
    enable: true, tlsVerifyMode: "verify", inboundSyncMode: "all"
  }' | api POST nodes/add -H 'Content-Type: application/json' --data-binary @- | jq -r .id)"
  # The head adopts the node's inbounds on its next sync.
  for _ in {1..30}; do
    inbounds="$(api GET inbounds/list | jq -c --argjson node "$node_id" '[.[] | select(.nodeId == $node)]')"
    [[ "$(jq length <<<"$inbounds")" -lt "$expected" ]] || break
    sleep 2
  done
  [[ "$(jq length <<<"$inbounds")" -ge "$expected" ]] || die "The head has not adopted the node's inbounds."
  # XHTTP first: its few long connections pass where Vision's connection per request gets frozen; Hysteria2 last,
  # as mobile networks drop UDP.
  new_ids="$(jq -c 'sort_by({xhttp: 1, tcp: 2, hysteria: 3}[.streamSettings | fromjson? // . | .network] // 4) | map(.id)' \
    <<<"$inbounds")"
  others="$(shared_inbounds)"
  shift_by="$(jq length <<<"$new_ids")"
  for id in $(jq -r '.[]' <<<"$others"); do
    api GET "inbounds/get/$id" |
      jq -c --argjson by "$shift_by" '{subSortIndex: (.subSortIndex + $by)}' |
      api POST "inbounds/$id/subSortIndex" -H 'Content-Type: application/json' --data-binary @- >/dev/null
  done
  rank=1
  for id in $(jq -r '.[]' <<<"$new_ids"); do
    # The head keeps its own copy of the inbound, which hands out the node's IP: a domain makes TUN clients resolve
    # it through the tunnel they are building.
    api GET "inbounds/get/$id" | jq -c --arg address "$address" --argjson rank "$rank" \
      'del(.clientStats) | .shareAddrStrategy = "custom" | .shareAddr = $address | .subSortIndex = $rank' |
      api POST "inbounds/update/$id" -H 'Content-Type: application/json' --data-binary @- >/dev/null
    rank=$((rank + 1))
  done
  emails="$(api GET clients/list | jq -c --arg group "$users_group" '[.[] | select(.group == $group) | .email]')"
  if [[ "$emails" != "[]" ]]; then
    jq -nc --argjson emails "$emails" --argjson ids "$new_ids" '{emails: $emails, inboundIds: $ids}' |
      api POST clients/bulkAttach -H 'Content-Type: application/json' --data-binary @- >/dev/null
  fi
  # The installer's client only proved the node works; people come from the group.
  api POST clients/admin/detach -H 'Content-Type: application/json' --data "{\"inboundIds\":$new_ids}" >/dev/null
  [[ "$(api GET clients/get/admin | jq -c .inboundIds)" != "[]" ]] || api POST clients/del/admin >/dev/null
  log "Joined: inbounds $new_ids first in the subscriptions, $(jq length <<<"$emails") clients attached"
}

# drop_node <name>: removes the node and its inbounds from the head; the clients keep their other inbounds.
drop_node() {
  local name="$1" node_id id
  load_panel
  node_id="$(api GET nodes/list | jq -r --arg name "$name" '.[] | select(.name == $name) | .id')"
  [[ -n "$node_id" ]] || die "The head has no node $name."
  for id in $(api GET inbounds/list | jq -r --argjson node "$node_id" '.[] | select(.nodeId == $node) | .id'); do
    api POST "inbounds/del/$id" >/dev/null
  done
  api POST "nodes/del/$node_id" >/dev/null
  log "Node $name and its inbounds are off the head"
}
