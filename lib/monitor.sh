# Exit watch for a bridge. A head reports a node that stops answering, not a bridge whose path to the exit got
# blocked: every five minutes the bridge probes its exit through the panel and tells Telegram when that changes.

monitor_env=/etc/vpn-monitor.env
exit_state=/var/lib/vpn-monitor/exit

schedule_exit_check() {
  log "Exit check every 5 minutes, changes reported to Telegram"
  install -m 600 /dev/null "$monitor_env"
  printf 'TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' "$TELEGRAM_BOT_TOKEN" "$TELEGRAM_CHAT_ID" >"$monitor_env"
  schedule vpn-exit-check check-exit "Probe the bridge's exit through the panel" \
    $'OnBootSec=2min\nOnUnitActiveSec=5min' "$monitor_env"
}

# check_exit: probes the exit outbound for real and messages Telegram when the result differs from the last run.
check_exit() {
  local outbounds result state previous=up text
  load_panel
  # The panel answers with the Xray settings as JSON in a string.
  outbounds="$(api POST xray/ | jq -c 'fromjson | .xraySetting.outbounds')"
  result="$(api POST xray/testOutbound \
    --data-urlencode "outbound=$(jq -c '.[] | select(.tag == "exit")' <<<"$outbounds")" \
    --data-urlencode "allOutbounds=$outbounds" --data-urlencode mode=real)" ||
    result='{"success": false, "error": "the panel did not answer"}'
  state="$(jq -r 'if .success then "up" else "down" end' <<<"$result")"
  [[ ! -s "$exit_state" ]] || previous="$(<"$exit_state")"
  [[ "$state" != "$previous" ]] || return 0
  install -D -m 644 /dev/null "$exit_state"
  echo "$state" >"$exit_state"
  if [[ "$state" == up ]]; then
    text="🟢 $(hostname -s): the exit answers again ($(jq -r .delay <<<"$result") ms)"
  else
    text="🔴 $(hostname -s): the exit does not answer ($(jq -r '.error // .msg // "no answer"' <<<"$result"))"
  fi
  telegram "$TELEGRAM_BOT_TOKEN" sendMessage --data-urlencode "chat_id=$TELEGRAM_CHAT_ID" \
    --data-urlencode "text=$text" >/dev/null
}
