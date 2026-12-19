# Server basics shared by the node and the head: packages, kernel, SSH, firewall, fail2ban, Telegram, timers.

log() { printf '\033[32m==>\033[0m %s\n' "$*"; }
die() {
  printf '\033[31mError:\033[0m %s\n' "$*" >&2
  exit 1
}

require_root() { [[ $EUID -eq 0 ]] || die "Run as root."; }

# store <file> <text>: the text as the file, which only root reads.
store() {
  install -D -m 600 /dev/null "$1"
  printf '%s\n' "$2" >"$1"
}

# telegram <token> <method> [curl args]: calls a Bot API method and prints its result, or fails with Telegram's
# reason. 75 s outlasts the invite bot's 60 s long poll.
telegram() {
  local token="$1" method="$2"
  shift 2
  curl -sS -m 75 "https://api.telegram.org/bot$token/$method" "$@" |
    jq -c 'if .ok then .result else error(.description) end'
}

# send_message <token> <chat> <text> [curl args]: a message without a link preview, which would have Telegram fetch
# the link in it, a subscription's among them.
send_message() {
  local token="$1" chat="$2" text="$3"
  shift 3
  telegram "$token" sendMessage --data-urlencode "chat_id=$chat" --data-urlencode "text=$text" \
    --data-urlencode 'link_preview_options={"is_disabled":true}' "$@" >/dev/null
}

# require_ipv4 <value> <name>: an address from the command line goes into firewall rules, which are written last.
require_ipv4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "$2 must be an IPv4 address, not '$1'."; }

# resolve_ipv4 <host>: its first IPv4 address; fails when the name does not resolve.
resolve_ipv4() { getent ahostsv4 "$1" | awk 'NR == 1 { print $1; found = 1 } END { exit !found }'; }

# schedule <unit> <install.sh command> <description> <timer lines> [environment file]: the command as a oneshot
# service on a timer, started now.
schedule() {
  local unit="$1" command="$2" description="$3" timer="$4" environment="${5:-}"
  cat >"/etc/systemd/system/$unit.service" <<UNIT
[Unit]
Description=$description

[Service]
Type=oneshot
${environment:+EnvironmentFile=$environment}
ExecStart=$root/install.sh $command
UNIT
  cat >"/etc/systemd/system/$unit.timer" <<UNIT
[Unit]
Description=$description

[Timer]
$timer

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now -q "$unit.timer"
}

# daemon <unit> <install.sh command> <description> [environment file]: the command as a service beside the panel,
# started again whenever it ends, restarted now.
daemon() {
  local unit="$1" command="$2" description="$3" environment="${4:-}"
  cat >"/etc/systemd/system/$unit.service" <<UNIT
[Unit]
Description=$description
After=network-online.target x-ui.service
Wants=network-online.target

[Service]
${environment:+EnvironmentFile=$environment}
ExecStart=$root/install.sh $command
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
  systemctl enable -q "$unit.service"
  systemctl restart "$unit.service"
}

install_packages() {
  command -v apt-get >/dev/null || die "Debian or Ubuntu is required."
  apt-get update -q
  # Hoster images lag months behind on kernel and OpenSSH security fixes.
  DEBIAN_FRONTEND=noninteractive apt-get full-upgrade -y -q -o Dpkg::Options::=--force-confold
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@"
}

default_interface() { ip -o -4 route show default | awk '{ print $5; exit }'; }

tune_kernel() {
  log "Kernel: BBR, fq and buffers sized for QUIC"
  install -m 644 "$root/config/sysctl.conf" /etc/sysctl.d/99-vpn.conf
  sysctl -q --system
  local interface
  interface="$(default_interface)"
  cat >/etc/systemd/system/qdisc-fq.service <<UNIT
[Unit]
Description=fq qdisc on $interface
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$(command -v tc) qdisc replace dev $interface root fq
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now -q qdisc-fq.service
}

# Small servers run the panel, Xray and, on a node, Caddy side by side with no swap, and the kernel has killed Xray
# for memory on a 1 GB head: a swap file takes the peaks, and the journal stops growing past 100 MB.
fit_memory() {
  log "Memory: 1 GB swap file where there is no swap, journal capped at 100 MB"
  if [[ -z "$(swapon --show --noheadings)" ]]; then
    fallocate -l 1G /swapfile
    chmod 600 /swapfile
    mkswap -q /swapfile
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >>/etc/fstab
  fi
  mkdir -p /etc/systemd/journald.conf.d
  printf '[Journal]\nSystemMaxUse=100M\nRuntimeMaxUse=50M\n' >/etc/systemd/journald.conf.d/size.conf
  systemctl restart systemd-journald
}

ssh_access_file=/root/vpn-ssh.txt

# A new sudo user on a random port, key login only; root and passwords stop working. The access line is
# printed and kept in $ssh_access_file at once, so a later failed step cannot lock the owner out, and a
# rerun keeps that user instead of adding another one.
harden_ssh() {
  local public_key="$1" port ssh_user ssh_password
  if [[ -s "$ssh_access_file" ]]; then
    log "SSH already hardened: $(head -1 "$ssh_access_file")"
    return 0
  fi
  ssh-keygen -l -f - <<<"$public_key" >/dev/null 2>&1 || die "Not an SSH public key: $public_key"

  log "SSH: new sudo user, random port, key login only"
  # SSH_USER and SSH_PORT let a remote operator know the new access before the session that started it drops.
  ssh_user="${SSH_USER:-$(shuf -n 1 -e orbit falcon cedar quartz harbor lumen nimbus ember tundra vertex)$(shuf -i 1000-9999 -n 1)}"
  ssh_password="$(openssl rand -base64 24 | tr -d '/+=' | head -c 20)"
  port="${SSH_PORT:-$(shuf -i 20000-49000 -n 1)}"
  useradd -m -s /bin/bash -G sudo "$ssh_user"
  echo "$ssh_user:$ssh_password" | chpasswd
  install -d -m 700 -o "$ssh_user" -g "$ssh_user" "/home/$ssh_user/.ssh"
  printf '%s\n' "$public_key" >"/home/$ssh_user/.ssh/authorized_keys"
  chown "$ssh_user:$ssh_user" "/home/$ssh_user/.ssh/authorized_keys"
  chmod 600 "/home/$ssh_user/.ssh/authorized_keys"
  echo "$ssh_user ALL=(ALL) NOPASSWD:ALL" >/etc/sudoers.d/90-vpn
  chmod 440 /etc/sudoers.d/90-vpn
  visudo -c -q

  # 00- sorts before the 50-cloud-init.conf of cloud images, and sshd keeps the first value it reads.
  cat >/etc/ssh/sshd_config.d/00-vpn.conf <<CONF
Port $port
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
CONF
  sshd -t
  store "$ssh_access_file" "$(printf 'ssh -p %s %s@<server ip>   (root and passwords are off)\nSudo password for the hoster console: %s' \
    "$port" "$ssh_user" "$ssh_password")"
  if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
  else
    systemctl restart ssh
  fi
  log "SSH: $(head -1 "$ssh_access_file") — also in $ssh_access_file"
}

# protect <tcp ports> <udp ports> <udp hop range> [nft rule …]: default-drop firewall plus fail2ban on SSH;
# empty arguments open nothing, and each rule opens a port to one address.
protect() {
  local tcp_ports="$1" udp_ports="$2" hop_ports="$3" ssh_port_list interface udp_rule="" hop_table=""
  local rule rule_lines=""
  shift 3
  for rule in "$@"; do rule_lines+=$'\n\t\t'"$rule"; done
  ssh_port_list="$(sshd -T | awk '$1 == "port" { print $2 }' | paste -sd, -)"
  interface="$(default_interface)"
  log "Firewall: drop everything but SSH ($ssh_port_list) and the VPN ports"
  [[ -n "$udp_ports" ]] && udp_rule="udp dport { $udp_ports } accept"
  # Hysteria2 clients hop over this range; the redirect only sees the first packet of a flow, so replies
  # to the server's own outgoing UDP (WARP, DNS) are never caught by it.
  [[ -n "$hop_ports" ]] && hop_table="table inet hysteria_hop {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname \"$interface\" udp dport $hop_ports redirect to :$hysteria_port
	}
}"
  systemctl disable --now ufw firewalld >/dev/null 2>&1 || true
  # ICMP goes before the invalid drop: conntrack marks IPv6 neighbour discovery invalid, and dropping it
  # loses the IPv6 gateway, so every IPv6 connection times out.
  cat >/etc/nftables.conf <<NFT
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iif lo accept
		ct state established,related accept
		meta l4proto { icmp, ipv6-icmp } accept
		ct state invalid drop
		tcp dport { $ssh_port_list, $tcp_ports } accept
		$udp_rule$rule_lines
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}

$hop_table
NFT
  nft -c -f /etc/nftables.conf
  systemctl enable -q nftables
  systemctl restart nftables

  cat >/etc/fail2ban/jail.d/sshd.local <<JAIL
[sshd]
enabled = true
port = $ssh_port_list
backend = systemd
banaction = nftables-multiport
maxretry = 6
findtime = 1h
bantime = 1d
JAIL
  # flush ruleset above dropped fail2ban's tables; a restart recreates them.
  systemctl enable -q fail2ban
  systemctl restart fail2ban
}
