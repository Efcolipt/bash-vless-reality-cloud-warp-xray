# Invite bot on the head: a person opens the shared link, presses Start and gets a personal subscription. The link,
# t.me/<bot>?start=<code>, is the only gate. The new client gets a random name, the invite inbounds and the person's
# Telegram ID, so writing to the bot again returns the same subscription, and the panel's own bot knows them too.
# Installing again issues a new code: the old link stops giving out subscriptions, the given ones keep working.

invite_env=/etc/vpn-invite-bot.env
invite_help="Этот бот выдаёт личную подписку VPN по ссылке-приглашению. Попроси ссылку у того, кто тебя подключает."
invite_panel_down="Сервер сейчас не отвечает, попробуй через пару минут."
invite_howto="Открой ссылку: там QR-код и кнопки, чтобы добавить подписку в Happ или другое приложение. Подписка только твоя, никому её не пересылай. Потеряешь — нажми «Моя подписка»."
invite_button='{"keyboard":[[{"text":"Моя подписка"}]],"resize_keyboard":true,"is_persistent":true}'

# install_invite_bot <inbound ids>: the bot as a service with a new code; INVITE_BOT_TOKEN is BotFather's token.
install_invite_bot() {
  local inbounds="${1:-}" id bot code
  require_root
  [[ "$inbounds" =~ ^[0-9]+(,[0-9]+)*$ ]] ||
    die "usage: INVITE_BOT_TOKEN=<token> install.sh invite-bot <inbound ids, such as 27,26,28>"
  [[ -n "${INVITE_BOT_TOKEN:-}" ]] || die "Set INVITE_BOT_TOKEN to the token BotFather gave the invite bot."
  load_panel
  for id in ${inbounds//,/ }; do
    api GET "inbounds/get/$id" >/dev/null || die "The panel has no inbound $id."
  done
  bot="$(telegram getMe | jq -r .username)" || die "Telegram refused INVITE_BOT_TOKEN."
  code="$(openssl rand -hex 16)"
  log "Invite bot @$bot for inbounds $inbounds"
  install -m 600 /dev/null "$invite_env"
  printf 'INVITE_BOT_TOKEN=%s\nINVITE_INBOUNDS=%s\nINVITE_CODE=%s\n' "$INVITE_BOT_TOKEN" "$inbounds" "$code" >"$invite_env"
  cat >/etc/systemd/system/vpn-invite-bot.service <<UNIT
[Unit]
Description=Telegram bot that gives out personal VPN subscriptions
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
  echo "Invite link: https://t.me/$bot?start=$code"
}

# run_invite_bot: long-polls Telegram for private messages and answers each one.
run_invite_bot() {
  local offset=0 updates update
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
      answer_invite "$update" || :
    done < <(jq -c '.[]' <<<"$updates")
  done
}

# answer_invite <update>: private messages only. Someone the panel knows by Telegram ID gets their subscription back;
# anyone else gets a new one only with the link's code.
answer_invite() {
  local chat from text sub_id
  IFS=$'\t' read -r chat from text < <(jq -r 'select(.message.chat.type == "private")
    | [.message.chat.id, .message.from.id, .message.text // ""] | @tsv' <<<"$1") || return 0
  sub_id="$(api GET "clients/get/tgId/$from" | jq -r '.[0].client.subId // empty')" || {
    reply "$chat" "$invite_panel_down"
    return 0
  }
  if [[ -z "$sub_id" ]]; then
    [[ "$text" == "/start $INVITE_CODE" ]] || {
      reply "$chat" "$invite_help"
      return 0
    }
    sub_id="$(new_subscription "$from")" || {
      reply "$chat" "$invite_panel_down"
      return 0
    }
  fi
  reply "$chat" "$(printf 'Твоя личная подписка:\n%s%s\n\n%s' "$subscription_base" "$sub_id" "$invite_howto")" \
    --data-urlencode "reply_markup=$invite_button"
}

# new_subscription <telegram id>: a client with a random name on the invite inbounds; prints its subscription ID.
new_subscription() {
  local sub_id
  sub_id="$(openssl rand -hex 8)"
  # Vision is what the VLESS TCP inbound needs; the panel keeps it off XHTTP and Hysteria2 per inbound.
  jq -nc --arg email "p-$(openssl rand -hex 4)" --arg sub_id "$sub_id" --argjson tg_id "$1" \
    --argjson inbounds "[$INVITE_INBOUNDS]" '{
    client: {
      email: $email, subId: $sub_id, flow: "xtls-rprx-vision", enable: true, limitIp: 0, totalGB: 0,
      expiryTime: 0, tgId: $tg_id, comment: "", reset: 0
    },
    inboundIds: $inbounds
  }' | api POST clients/add -H 'Content-Type: application/json' --data-binary @- >/dev/null && echo "$sub_id"
}

# telegram <method> [curl args]: calls the invite bot's Bot API method and prints its result.
telegram() {
  local method="$1"
  shift
  curl -fsS -m 75 "https://api.telegram.org/bot$INVITE_BOT_TOKEN/$method" "$@" |
    jq -c 'if .ok then .result else error(.description) end'
}

# reply <chat> <text> [curl args]: answers without a link preview, which would have Telegram fetch the subscription.
reply() {
  local chat="$1" text="$2"
  shift 2
  telegram sendMessage --data-urlencode "chat_id=$chat" --data-urlencode "text=$text" \
    --data-urlencode 'link_preview_options={"is_disabled":true}' "$@" >/dev/null
}
