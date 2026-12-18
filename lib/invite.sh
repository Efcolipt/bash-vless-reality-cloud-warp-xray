# Invite bot on the head: a person opens the shared link, presses Start and gets a personal subscription. The link,
# t.me/<bot>?start=<code>, is the only gate. The new client gets a random name, the people's group with every shared
# inbound, and the person's Telegram ID, so writing to the bot again returns the same subscription and the panel's own
# bot knows them too. Installing again keeps the code; a new code takes deleting the env file first, and then the old
# link stops giving out subscriptions while the given ones keep working.

invite_env=/etc/vpn-invite-bot.env
invite_label="Моя подписка"
invite_leak_label="Проверить утечку"
invite_help="Этот бот выдаёт личную подписку VPN по ссылке-приглашению. Попроси ссылку у того, кто тебя подключает."
invite_panel_down="Сервер сейчас не отвечает, попробуй через пару минут."
invite_howto="Как подключить:
1. Установи Happ, если его ещё нет.
2. Открой ссылку выше и в блоке «Добавить в приложение» нажми «Happ» — подписка добавится сама. На компьютере скопируй ссылку и добавь её в Happ как подписку.
3. В Happ выбери эту подписку и включи VPN.
4. Старую общую подписку удали.

Подписка только твоя, никому её не пересылай. Потеряешь — нажми «$invite_label»."
invite_leak="Проверка утечки:
1. Включи VPN.
2. Открой https://browserleaks.com/ip — страна не должна быть Россией, а в строке провайдера не должно быть твоего домашнего или мобильного оператора.
3. Открой https://browserleaks.com/dns — среди DNS-серверов тоже не должно быть России и твоего оператора.

Если видишь Россию или своего оператора — напиши тому, кто тебя подключил."
invite_button="{\"keyboard\":[[{\"text\":\"$invite_label\"},{\"text\":\"$invite_leak_label\"}]],\"resize_keyboard\":true,\"is_persistent\":true}"

# install_invite_bot: the bot as a service, with the installed code or a new one; INVITE_BOT_TOKEN is BotFather's token.
install_invite_bot() {
  local bot code=""
  require_root
  [[ -n "${INVITE_BOT_TOKEN:-}" ]] || die "Set INVITE_BOT_TOKEN to the token BotFather gave the invite bot."
  load_panel
  bot="$(telegram "$INVITE_BOT_TOKEN" getMe | jq -r .username)" || die "Telegram refused INVITE_BOT_TOKEN."
  [[ ! -s "$invite_env" ]] || code="$(sed -n 's/^INVITE_CODE=//p' "$invite_env")"
  [[ -n "$code" ]] || code="$(openssl rand -hex 16)"
  log "Invite bot @$bot"
  install -m 600 /dev/null "$invite_env"
  printf 'INVITE_BOT_TOKEN=%s\nINVITE_CODE=%s\n' "$INVITE_BOT_TOKEN" "$code" >"$invite_env"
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
  local offset=0 updates settings id chat from text
  # An assignment, not an argument: a panel that is not up yet ends the service, and systemd starts it again.
  settings="$(api POST setting/all)"
  set_subscription_base "$(panel_host)" "$settings"
  while true; do
    updates="$(telegram "$INVITE_BOT_TOKEN" getUpdates --data-urlencode "offset=$offset" \
      --data-urlencode timeout=60 --data-urlencode 'allowed_updates=["message"]')" || {
      sleep 5
      continue
    }
    # One row per update, so the offset passes group messages too; only private ones carry a chat.
    while IFS=$'\t' read -r id chat from text; do
      offset=$((id + 1))
      # A failed answer is the sender's to retry; the loop goes on with the next message.
      [[ -z "$chat" ]] || answer_invite "$chat" "$from" "$text" || :
    done < <(jq -r '.[] | [.update_id] + (.message // {} | if .chat.type == "private"
      then [.chat.id, .from.id, .text // ""] else [] end) | @tsv' <<<"$updates")
  done
}

# answer_invite <chat> <telegram id> <text>: the leak check, the sender's subscription, the help for a stranger, or
# the panel is down.
answer_invite() {
  local chat="$1" link
  if [[ "$3" == "$invite_leak_label" ]]; then
    reply "$chat" "$invite_leak" --data-urlencode "reply_markup=$invite_button"
  elif ! link="$(invite_link "$2" "$3")"; then
    reply "$chat" "$invite_panel_down"
  elif [[ -z "$link" ]]; then
    reply "$chat" "$invite_help"
  else
    reply "$chat" "$(printf 'Твоя личная подписка:\n%s\n\n%s' "$link" "$invite_howto")" \
      --data-urlencode "reply_markup=$invite_button"
  fi
}

# invite_link <telegram id> <text>: the sender's subscription link, a new one only with the link's code; nothing for a
# stranger without it.
invite_link() {
  local sub_id
  sub_id="$(api GET "clients/get/tgId/$1" | jq -r '.[0].client.subId // empty')" || return
  if [[ -z "$sub_id" ]]; then
    [[ "$2" == "/start $INVITE_CODE" ]] || return 0
    sub_id="$(new_subscription "$1")" || return
  fi
  echo "$subscription_base$sub_id"
}

# new_subscription <telegram id>: a client with a random name in the people's group, on every shared inbound; prints
# its subscription ID.
new_subscription() {
  local sub_id inbounds
  inbounds="$(shared_inbounds)" && [[ "$inbounds" != "[]" ]] || return 1
  sub_id="$(openssl rand -hex 8)"
  # Vision is what the VLESS TCP inbound needs; the panel keeps it off XHTTP and Hysteria2 per inbound.
  jq -nc --arg email "p-$(openssl rand -hex 4)" --arg sub_id "$sub_id" --argjson tg_id "$1" \
    --arg group "$users_group" --argjson inbounds "$inbounds" '{
    client: {
      email: $email, subId: $sub_id, flow: "xtls-rprx-vision", enable: true, limitIp: 0, totalGB: 0,
      expiryTime: 0, tgId: $tg_id, group: $group, comment: "", reset: 0
    },
    inboundIds: $inbounds
  }' | api POST clients/add -H 'Content-Type: application/json' --data-binary @- >/dev/null && echo "$sub_id"
}

# reply <chat> <text> [curl args]: answers without a link preview, which would have Telegram fetch the subscription.
reply() {
  local chat="$1" text="$2"
  shift 2
  telegram "$INVITE_BOT_TOKEN" sendMessage --data-urlencode "chat_id=$chat" --data-urlencode "text=$text" \
    --data-urlencode 'link_preview_options={"is_disabled":true}' "$@" >/dev/null
}
