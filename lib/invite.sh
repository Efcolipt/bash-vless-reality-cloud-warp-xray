# Invite bot on the head: personal subscriptions through Telegram, with nothing kept about people. An admin (an ID
# in the panel's Telegram bot settings) sends /invite [count]: each invite is a disabled client with a random name,
# the invite inbounds and a one-time code in its comment, handed back as a t.me link. Opening the link enables that
# client, clears the code and answers with its subscription link. Telegram IDs, names and chats are read only to
# answer and are never written anywhere: the panel holds the clients and the codes, nothing else.

invite_env=/etc/vpn-invite-bot.env
# The panel pushes a change of up to 32 clients to a node client by client and re-pushes whole inbounds above that
# (nodeBulkPushThreshold in 3x-ui), so one /invite stays at 32.
invite_max=32
invite_help="Этот бот выдаёт личную подписку VPN по ссылке-приглашению. Попроси ссылку у того, кто тебя подключает."
invite_admin_help="/invite — одно приглашение, /invite 5 — пять (не больше $invite_max). Каждое работает один раз."
invite_refused="Эта ссылка недействительна или уже использована. Попроси новую."
invite_panel_down="Сервер сейчас не отвечает, попробуй через пару минут."
invite_howto="Открой ссылку: там QR-код и кнопки, чтобы добавить подписку в Happ или другое приложение. Подписка только твоя, никому её не пересылай."

# install_invite_bot <inbound ids>: the bot as a service; INVITE_BOT_TOKEN is the token BotFather gave it.
install_invite_bot() {
  local inbounds="${1:-}" id
  require_root
  [[ "$inbounds" =~ ^[0-9]+(,[0-9]+)*$ ]] ||
    die "usage: INVITE_BOT_TOKEN=<token> install.sh invite-bot <inbound ids, such as 27,26,28>"
  [[ -n "${INVITE_BOT_TOKEN:-}" ]] || die "Set INVITE_BOT_TOKEN to the token BotFather gave the invite bot."
  load_panel
  for id in ${inbounds//,/ }; do
    api GET "inbounds/get/$id" >/dev/null || die "The panel has no inbound $id."
  done
  [[ -n "$(invite_admins)" ]] || die "Set the admins' Telegram IDs in the panel's Telegram bot settings first."
  log "Invite bot for inbounds $inbounds"
  install -m 600 /dev/null "$invite_env"
  printf 'INVITE_BOT_TOKEN=%s\nINVITE_INBOUNDS=%s\n' "$INVITE_BOT_TOKEN" "$inbounds" >"$invite_env"
  cat >/etc/systemd/system/vpn-invite-bot.service <<UNIT
[Unit]
Description=Telegram bot that hands out personal VPN subscriptions
After=network-online.target x-ui.service
Wants=network-online.target

[Service]
EnvironmentFile=$invite_env
ExecStart=$root/install.sh run-invite-bot
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable -q vpn-invite-bot.service
  systemctl restart vpn-invite-bot.service
}

# run_invite_bot: long-polls Telegram for private messages and answers each one.
run_invite_bot() {
  local admins offset=0 updates update
  admins="$(invite_admins)"
  invite_bot_name="$(telegram getMe | jq -r .username)"
  set_subscription_base "$(panel_host)" "$(api POST setting/all)"
  while true; do
    updates="$(telegram getUpdates --data-urlencode "offset=$offset" --data-urlencode timeout=60 \
      --data-urlencode 'allowed_updates=["message"]')" || {
      sleep 5
      continue
    }
    while read -r update; do
      offset="$(($(jq -r .update_id <<<"$update") + 1))"
      # A failed answer is the sender's to retry; the loop goes on with the next message.
      answer_invite "$update" "$admins" || :
    done < <(jq -c '.[]' <<<"$updates")
  done
}

# invite_admins: the panel's Telegram admin IDs as ",id,id," for a membership test; a forum topic suffix is dropped.
invite_admins() {
  api POST setting/all | jq -r '.tgBotChatId // "" | split(",") | map(split(":")[0] | gsub(" "; ""))
    | map(select(. != "")) | if length > 0 then "," + join(",") + "," else "" end'
}

# answer_invite <update> <admins>: private messages only; the sender's ID is read for the admin check and dropped.
answer_invite() {
  local chat from text count
  [[ "$(jq -r '.message.chat.type // ""' <<<"$1")" == private ]] || return 0
  chat="$(jq -r .message.chat.id <<<"$1")"
  from="$(jq -r .message.from.id <<<"$1")"
  text="$(jq -r '.message.text // ""' <<<"$1")"
  case "$text" in
    "/start "*) reply "$chat" "$(claim_invite "${text#/start }")" ;;
    /invite*)
      if [[ "$2" == *",$from,"* ]]; then
        count="${text#/invite}"
        reply "$chat" "$(create_invites "${count//[[:space:]]/}")"
      else
        reply "$chat" "$invite_help"
      fi
      ;;
    *) if [[ "$2" == *",$from,"* ]]; then reply "$chat" "$invite_admin_help"; else reply "$chat" "$invite_help"; fi ;;
  esac
}

# create_invites [count]: that many disabled clients with random names and one-time codes; prints their links.
create_invites() {
  local count="${1:-1}" clients i
  [[ "$count" =~ ^[0-9]+$ ]] && ((count >= 1 && count <= invite_max)) || {
    echo "$invite_admin_help"
    return 0
  }
  # Vision is what the VLESS TCP inbound needs; the panel keeps it off XHTTP and Hysteria2 per inbound.
  clients="$(for ((i = 0; i < count; i++)); do
    jq -nc --arg email "p-$(openssl rand -hex 4)" --arg sub_id "$(openssl rand -hex 8)" \
      --arg code "$(openssl rand -hex 16)" --argjson inbounds "[$INVITE_INBOUNDS]" '{
      client: {
        email: $email, subId: $sub_id, flow: "xtls-rprx-vision", enable: false, limitIp: 0, totalGB: 0,
        expiryTime: 0, tgId: 0, comment: ("invite " + $code), reset: 0
      },
      inboundIds: $inbounds
    }'
  done | jq -sc .)"
  api POST clients/bulkCreate -H 'Content-Type: application/json' --data "$clients" >/dev/null || {
    echo "$invite_panel_down"
    return 0
  }
  echo "Приглашения, каждое работает один раз:"
  jq -r --arg bot "$invite_bot_name" \
    '.[] | "https://t.me/" + $bot + "?start=" + (.client.comment | ltrimstr("invite "))' <<<"$clients"
}

# claim_invite <code>: enables the client holding the code, clears the code and prints its subscription link.
claim_invite() {
  local code="$1" email client
  [[ "$code" =~ ^[0-9a-f]{32}$ ]] || {
    echo "$invite_refused"
    return 0
  }
  email="$(api GET clients/list | jq -r --arg comment "invite $code" '.[] | select(.comment == $comment) | .email')" || {
    echo "$invite_panel_down"
    return 0
  }
  [[ -n "$email" ]] || {
    echo "$invite_refused"
    return 0
  }
  # The update replaces the whole client: the record goes back in the shape the panel takes, the UUID as id.
  client="$(api GET "clients/get/$email" | jq -c '.client | {
    id: .uuid, email, subId, password, auth, flow, security, limitIp, limitHwid, totalGB, expiryTime, enable: true,
    tgId, group, comment: "", reset, resetDay, resetWeekday, resetMax, trafficReset, trafficResetDay, secret, adTag
  }')" && api POST "clients/update/$email" -H 'Content-Type: application/json' --data "$client" >/dev/null || {
    echo "$invite_panel_down"
    return 0
  }
  printf 'Готово, это твоя личная подписка:\n%s%s\n\n%s\n' "$subscription_base" "$(jq -r .subId <<<"$client")" \
    "$invite_howto"
}

# telegram <method> [curl args]: calls the invite bot's Bot API method and prints its result.
telegram() {
  local method="$1"
  shift
  curl -fsS -m 75 "https://api.telegram.org/bot$INVITE_BOT_TOKEN/$method" "$@" |
    jq -c 'if .ok then .result else error(.description) end'
}

# reply <chat> <text>: answers without a link preview, which would have Telegram fetch the subscription.
reply() {
  telegram sendMessage --data-urlencode "chat_id=$1" --data-urlencode "text=$2" \
    --data-urlencode 'link_preview_options={"is_disabled":true}' >/dev/null
}
