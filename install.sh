#!/usr/bin/env bash
# VPN servers on 3x-ui. Run as root, from the clone in /opt/vpn or straight from GitHub
# (bash <(curl -fsSL <raw install.sh URL>) node vpn.example.com), which clones the repository there first:
#   install.sh node <domain> [ssh public key]               VPN node
#   install.sh exit <domain> <bridge ip> [ssh public key]   node abroad that serves only the bridge
#   install.sh bridge <domain> <exit link> [ssh public key] node in Russia: Russian sites direct, the rest via the exit
#   install.sh head [ssh public key]                        head panel, one subscription for all nodes
#   install.sh share-address <old ip> <new ip> [panel url]  after the server's IP changes
#   install.sh join-node < node's install-result.env        on the head: the node's inbounds to every person
#   install.sh drop-node <name>                             on the head: the node and its inbounds off the head
#   install.sh invite-bot                                   on the head: Telegram bot for personal subscriptions
#   install.sh watch                                        on the head: hourly check, morning report, panel logins
#   install.sh update-geodata                               what the nightly timer runs
#   install.sh check-exit                                   what a bridge's exit check runs
#   install.sh run-invite-bot                               what the invite bot service runs
#   install.sh watch-check | watch-nodes                    what the watch timers run
#   install.sh watch-logins | watch-atlas                   what the watch services run
set -euo pipefail

root="$(dirname "$(readlink -f "$0")")"
# Run from a pipe, the script has no libraries beside it: it brings the repository to /opt/vpn and runs from there.
if [[ ! -f "$root/lib/system.sh" ]]; then
  [[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
  command -v git >/dev/null || { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q git; }
  if [[ -d /opt/vpn/.git ]]; then
    git -C /opt/vpn pull -q --ff-only
  else
    git clone -q --depth 1 https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray.git /opt/vpn
  fi
  exec /opt/vpn/install.sh "$@"
fi
source "$root/lib/system.sh"
source "$root/lib/panel.sh"
source "$root/lib/decoy.sh"
source "$root/lib/monitor.sh"
source "$root/lib/head.sh"
source "$root/lib/invite.sh"
source "$root/lib/watch.sh"

xui_version=v3.11.0
# From 26.9.8 REALITY refuses a ClientHello without an X25519MLKEM768 key share, which clients on older cores
# still send (XTLS/Xray-core#7259).
xray_version="${XRAY_VERSION:-v26.6.27}"
reality_port=443
xhttp_port=11849
hysteria_port=11274
hysteria_hop_ports=20000-50000
decoy_port=8443
# Minimal Debian images ship without sudo, which the SSH user needs.
base_packages=(curl jq openssl nftables fail2ban sudo)
install_log=/root/vpn-install.log

# SSH and the firewall change under the session that runs an install, and that session may drop. The install
# runs as a transient systemd unit that outlives it; this terminal only follows the log.
if [[ -z "${INVOCATION_ID:-}" && "${1:-}" =~ ^(node|exit|bridge|head)$ ]]; then
  require_root
  unit="vpn-install-$(date +%s)"
  : >"$install_log"
  # --wait returns when the unit ends, with its result; a dropped session leaves the unit running. tail --pid
  # prints the log to its last line and stops once the waiting client is gone.
  systemd-run --quiet --wait --unit "$unit" \
    --setenv=XRAY_VERSION="$xray_version" \
    --setenv=XUI_ACME_EMAIL="${XUI_ACME_EMAIL:-}" --setenv=SSH_USER="${SSH_USER:-}" --setenv=SSH_PORT="${SSH_PORT:-}" \
    --setenv=HEAD_IP="${HEAD_IP:-}" \
    --setenv=TELEGRAM_BOT_TOKEN="${TELEGRAM_BOT_TOKEN:-}" --setenv=TELEGRAM_CHAT_ID="${TELEGRAM_CHAT_ID:-}" \
    --property=StandardOutput="append:$install_log" --property=StandardError="append:$install_log" \
    "$root/install.sh" "$@" &
  runner=$!
  tail -n +1 -f --pid="$runner" "$install_log"
  wait "$runner" || die "The install failed: see $install_log."
  exit 0
fi

# install_node <node | exit | bridge> <domain> <bridge ip | exit link | ""> [ssh public key]
# An exit takes VLESS REALITY only from its bridge; a bridge sends what is not Russian on to its exit. Both keep
# just TCP 443, which looks like any HTTPS site; HEAD_IP leaves the panel to the head alone.
install_node() {
  local mode="$1" domain="${2:?usage: install.sh $1 <domain> …}" peer="$3" public_key="${4:-}"
  local server_ip tcp_ports=80 udp_ports="" hop_ports="" rules=()
  require_root
  [[ "$mode" != exit ]] || require_ipv4 "$peer" "The bridge IP"
  [[ -z "${HEAD_IP:-}" ]] || require_ipv4 "$HEAD_IP" HEAD_IP
  [[ -z "${TELEGRAM_BOT_TOKEN:-}" || -n "${TELEGRAM_CHAT_ID:-}" ]] || die "Set TELEGRAM_CHAT_ID with TELEGRAM_BOT_TOKEN."
  server_ip="$(resolve_ipv4 "$domain")" || die "$domain does not resolve: create its A record first."
  install_packages "${base_packages[@]}"
  tune_kernel
  fit_memory
  [[ -z "$public_key" ]] || harden_ssh "$public_key"
  install_panel "$domain"
  install_decoy "$domain"
  pin_xray
  if [[ "$mode" == bridge ]]; then configure_bridge "$peer"; else configure_xray; fi
  add_inbounds "$domain" "$server_ip" "$mode"
  configure_subscription "$domain"
  schedule_geodata
  [[ "$mode" != bridge || -z "${TELEGRAM_BOT_TOKEN:-}" ]] || schedule_exit_check
  case "$mode" in
    node) tcp_ports+=", $reality_port, $xhttp_port" udp_ports="$hysteria_port, $hysteria_hop_ports" hop_ports="$hysteria_hop_ports" ;;
    exit) rules+=("ip saddr $peer tcp dport $reality_port accept") ;;
    bridge) tcp_ports+=", $reality_port" ;;
  esac
  if [[ -n "${HEAD_IP:-}" ]]; then
    rules+=("ip saddr $HEAD_IP tcp dport $XUI_PANEL_PORT accept")
  else
    tcp_ports+=", $XUI_PANEL_PORT"
  fi
  # An exit's only client is the bridge, whose link is printed below: its subscription port stays closed.
  [[ -n "${HEAD_IP:-}" || "$mode" == exit ]] || tcp_ports+=", $subscription_port"
  protect "$tcp_ports" "$udp_ports" "$hop_ports" "${rules[@]}"
  systemctl restart x-ui
  wait_for_panel
  if [[ "$mode" == exit ]]; then
    local exit_link
    exit_link="$(curl -fsSk --resolve "$domain:$subscription_port:127.0.0.1" "$subscription_base$sub_id" |
      base64 -d | grep -m1 '^vless://')" || die "No exit link: copy the admin client's VLESS link from the panel."
    summary "Exit link for the bridge: $exit_link"
  else
    summary "Subscription: $subscription_base$sub_id"
  fi
}

install_head() {
  local public_key="${1:-}"
  require_root
  install_packages "${base_packages[@]}"
  tune_kernel
  fit_memory
  [[ -z "$public_key" ]] || harden_ssh "$public_key"
  install_panel
  configure_subscription "$(panel_host)"
  protect "80, $XUI_PANEL_PORT, $subscription_port" "" ""
  systemctl restart x-ui
  wait_for_panel
  summary "Subscriptions: $subscription_base<subscription ID>"
}

summary() {
  cat <<DONE

Done.
  Panel:  $XUI_ACCESS_URL
  Login:  $XUI_USERNAME / $XUI_PASSWORD
  Xray:   $(api GET server/status | jq -r .xray.version)
  $1
DONE
  [[ ! -s "$ssh_access_file" ]] || sed 's/^/  /' "$ssh_access_file"
  echo "The login, the password and the API token are kept in /etc/x-ui/install-result.env."
  # Container VPSes have no /boot kernels: find prints nothing there, and nothing is said.
  local latest_kernel
  latest_kernel="$(find /boot -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -1)"
  [[ -z "$latest_kernel" || "$latest_kernel" == "/boot/vmlinuz-$(uname -r)" ]] ||
    echo "A newer kernel is installed: reboot to load it (systemctl reboot)."
}

case "${1:-}" in
  node) install_node node "${2:-}" "" "${3:-}" ;;
  exit) install_node exit "${2:-}" "${3:?usage: install.sh exit <domain> <bridge ip> [ssh public key]}" "${4:-}" ;;
  bridge) install_node bridge "${2:-}" "${3:?usage: install.sh bridge <domain> <exit vless link> [ssh public key]}" "${4:-}" ;;
  head) install_head "${@:2}" ;;
  share-address)
    [[ $# -ge 3 ]] || die "usage: install.sh share-address <old ip> <new ip> [panel url]"
    if [[ -n "${4:-}" ]]; then
      panel="${4%/}"
      : "${XUI_API_TOKEN:?set XUI_API_TOKEN to the token of that panel}"
    else
      load_panel
    fi
    share_address "$2" "$3"
    ;;
  update-geodata)
    load_panel
    update_geodata
    ;;
  check-exit) check_exit ;;
  join-node) join_node ;;
  drop-node) drop_node "${2:?usage: install.sh drop-node <name>}" ;;
  invite-bot) install_invite_bot ;;
  run-invite-bot) run_invite_bot ;;
  watch) install_watch ;;
  watch-check) watch_check ;;
  watch-nodes) watch_nodes ;;
  watch-logins) watch_logins ;;
  watch-atlas) watch_atlas ;;
  *) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0" >&2 && exit 1 ;;
esac
