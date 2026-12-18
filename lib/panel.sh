# 3x-ui: install, API, Xray core, WARP, routing, inbounds, subscription, geodata, share address.

# install_panel <domain | ip>: installs 3x-ui (SQLite, the installer's choice below 500 clients) with a
# Let's Encrypt certificate for the domain, or for the server's IP when no domain is given; sets panel,
# certificate_dir and XUI_*. The installer's non-interactive PostgreSQL path starts x-ui before the DSN
# exists and leaves the panel without a database.
install_panel() {
  local domain="${1:-}" ssl_mode=ip
  [[ -n "$domain" ]] && ssl_mode=domain
  log "3x-ui $xui_version"
  curl -fsSL -o /tmp/x-ui-install.sh "https://raw.githubusercontent.com/MHSanaei/3x-ui/$xui_version/install.sh"
  # acme.sh installs under $HOME and the installer then calls /root/.acme.sh: runners without HOME break it.
  HOME=/root XUI_NONINTERACTIVE=1 XUI_SSL_MODE="$ssl_mode" XUI_DOMAIN="$domain" \
    bash /tmp/x-ui-install.sh "$xui_version" </dev/null
  certificate_dir="/root/cert/${domain:-ip}"
  [[ -s "$certificate_dir/fullchain.pem" ]] ||
    die "No certificate in $certificate_dir: check the A record and that port 80 is reachable."
  load_panel
  mkdir -p /etc/systemd/system/x-ui.service.d
  printf '[Service]\nLimitNOFILE=1048576\nLimitNPROC=infinity\n' >/etc/systemd/system/x-ui.service.d/limits.conf
  systemctl daemon-reload
  wait_for_panel
}

load_panel() {
  # shellcheck source=/dev/null
  source /etc/x-ui/install-result.env
  panel="${XUI_ACCESS_URL%/}"
}

# panel_host: the host of the panel's address, which also serves a head's subscriptions.
panel_host() {
  local host="${panel#*://}"
  echo "${host%%[:/]*}"
}

# api <method> <path> [curl args]: prints the answer's obj, fails when the panel answers success: false.
api() {
  local method="$1" path="$2"
  shift 2
  curl -fsS -X "$method" -H "Authorization: Bearer $XUI_API_TOKEN" "$panel/panel/api/$path" "$@" |
    jq -c 'if .success then .obj else error(.msg) end'
}

wait_for_panel() {
  for _ in {1..30}; do
    api GET server/status >/dev/null 2>&1 && return 0
    sleep 2
  done
  api GET server/status >/dev/null
}

pin_xray() {
  log "Xray $xray_version"
  api POST "server/installXray/$xray_version" >/dev/null
}

# Registers a WARP device through the panel and writes the routing, DNS and policy template with it.
configure_xray() {
  log "Cloudflare WARP, routing, DNS and policy"
  local xray_binary keys warp reserved warp_outbound
  xray_binary="$(ls /usr/local/x-ui/bin/xray-linux-*)"
  keys="$("$xray_binary" wg)"
  warp="$(api POST xray/warp/reg \
    --data-urlencode "privateKey=$(awk -F': ' '/^PrivateKey/ { print $2 }' <<<"$keys")" \
    --data-urlencode "publicKey=$(awk -F': ' '/PublicKey/ { print $2 }' <<<"$keys")" | jq -r .)"
  # reserved is the three raw bytes of client_id; jq's @base64d would mangle bytes above 127.
  # The endpoint is Cloudflare's IPv4: by name the core may dial the AAAA, which never answers (3x-ui #5205).
  reserved="$(jq -r '.config.config.client_id // .data.client_id' <<<"$warp" | base64 -d | od -An -tu1 | jq -sc .)"
  warp_outbound="$(jq -c --argjson reserved "$reserved" '.config.config as $device | {
    tag: "warp",
    protocol: "wireguard",
    streamSettings: { sockopt: { domainStrategy: "ForceIPv4v6" } },
    targetStrategy: "ForceIPv4v6",
    settings: {
      mtu: 1280,
      workers: 2,
      noKernelTun: true,
      secretKey: .data.private_key,
      address: [($device.interface.addresses.v4 + "/32"), ($device.interface.addresses.v6 + "/128")],
      reserved: $reserved,
      peers: [{
        publicKey: $device.peers[0].public_key,
        endpoint: (($device.peers[0].endpoint.v4 | sub(":[0-9]+$"; "")) + ":" + ($device.peers[0].endpoint.ports[0] | tostring))
      }]
    }
  }' <<<"$warp")"
  # The users' own sites go through WARP: many of them refuse foreign hosting addresses.
  api POST xray/update --data-urlencode "xraySetting=$(jq -c --argjson warp "$warp_outbound" \
    --argjson country_rules "$(country_rules warp direct)" '.outbounds += [$warp] | .routing.rules += $country_rules' \
    "$root/config/xray-template.json")" >/dev/null
}

# country_rules <outbound for the country's sites> <outbound for what the country blocks>: routing rules for
# $country. Its blocklists come from the panel's geosite_<CODE>.dat and geoip_<CODE>.dat (3x-ui ships
# runetfreedom's for RU) and join only when those files carry a "<code>-blocked" category: Xray refuses to start
# on a missing one. Blocked sites and Telegram never go through WARP or a domestic bridge, which the country cuts.
country_rules() {
  local own="$1" away="$2" code="${country^^}" geodata=/usr/local/x-ui/bin site="" ip="" ads=""
  # The files keep category names upper-case; Xray matches them in any case.
  grep -aqis -- "$country-blocked" "$geodata/geosite_$code.dat" && site="ext:geosite_$code.dat:$country-blocked"
  grep -aqis -- "$country-blocked" "$geodata/geoip_$code.dat" && ip="ext:geoip_$code.dat:$country-blocked"
  grep -aqis -- "category-ads-all" "$geodata/geosite_$code.dat" && ads="ext:geosite_$code.dat:category-ads-all"
  jq -nc --arg country "$country" --arg own "$own" --arg away "$away" --arg site "$site" --arg ip "$ip" --arg ads "$ads" '[
    (if $ads != "" then { type: "field", domain: [$ads], outboundTag: "blocked" } else empty end),
    { type: "field", ip: ([$ip | select(. != "")] + ["geoip:telegram"]), outboundTag: $away },
    (if $site != "" then { type: "field", domain: [$site], outboundTag: $away } else empty end),
    { type: "field", domain: ["geosite:category-" + $country], outboundTag: $own },
    { type: "field", ip: ["geoip:" + $country], outboundTag: $own }
  ]'
}

# configure_bridge <vless REALITY link of a client on the exit server>: users reach this server's domestic
# address, which blocks of foreign hosting addresses cannot cut. Sites of the bridge's country leave from it
# directly; everything else goes on to the exit, the first outbound and so the default. The template's
# exceptions leave through the exit too, and WARP stays the exit's business.
configure_bridge() {
  local link="$1" rest host_port query exit_outbound
  log "Bridge routing: geosite:category-$country and geoip:$country direct, the rest through the exit"
  [[ "$link" == vless://*security=reality* ]] || die "The exit must be a vless:// REALITY link."
  rest="${link#vless://}"
  host_port="${rest#*@}"
  host_port="${host_port%%\?*}"
  query="${rest#*\?}"
  query="${query%%#*}"
  link_param() { tr '&' '\n' <<<"$query" | awk -F= -v key="$1" '$1 == key { print $2; exit }'; }
  exit_outbound="$(jq -nc --arg id "${rest%%@*}" --arg host "${host_port%:*}" --argjson port "${host_port##*:}" \
    --arg flow "$(link_param flow)" --arg server_name "$(link_param sni)" --arg fingerprint "$(link_param fp)" \
    --arg public_key "$(link_param pbk)" --arg short_id "$(link_param sid)" '{
    tag: "exit",
    protocol: "vless",
    settings: { vnext: [{ address: $host, port: $port, users: [{ id: $id, encryption: "none", flow: $flow }] }] },
    streamSettings: {
      network: "tcp",
      security: "reality",
      realitySettings: {
        serverName: $server_name,
        fingerprint: (if $fingerprint == "" then "firefox" else $fingerprint end),
        publicKey: $public_key,
        shortId: $short_id,
        spiderX: "/"
      }
    }
  }')"
  api POST xray/update --data-urlencode "xraySetting=$(jq -c --argjson exit "$exit_outbound" \
    --argjson country_rules "$(country_rules direct exit)" '
    .outbounds = [$exit] + .outbounds
    | .routing.rules = [
        .routing.rules[]
        | select(.outboundTag != "warp")
        | if .outboundTag == "direct" then .outboundTag = "exit" else . end
      ] + $country_rules' "$root/config/xray-template.json")" >/dev/null
}

# add_inbounds <domain> <node | exit | bridge>: inbounds that share one client "admin", all three on a node and
# VLESS REALITY alone on an exit or a bridge; sets sub_id, its subscription ID.
add_inbounds() {
  local domain="$1" mode="$2" inbounds="VLESS REALITY $reality_port" server_ip flag uuid hysteria_auth
  [[ "$mode" != node ]] || inbounds+=", XHTTP REALITY $xhttp_port, Hysteria2 $hysteria_port"
  log "Inbounds: $inbounds"
  server_ip="$(getent ahostsv4 "$domain" | awk 'NR == 1 { print $1 }')"
  # Link names start with the flag of the country this server is in, as Cloudflare places it.
  flag="$(curl -fsS -m 15 https://www.cloudflare.com/cdn-cgi/trace | sed -n 's/^loc=//p' |
    jq -Rr 'explode | map(. + 127397) | implode')"
  uuid="$(api GET server/getNewUUID | jq -r .uuid)"
  sub_id="$(openssl rand -hex 8)"
  hysteria_auth="$(openssl rand -hex 16)"

  inbound_client() {
    jq -nc --arg flow "$1" --arg id "$uuid" --arg auth "$hysteria_auth" --arg sub_id "$sub_id" '{
      email: "admin", id: $id, auth: $auth, flow: $flow, subId: $sub_id,
      enable: true, limitIp: 0, totalGB: 0, expiryTime: 0, tgId: 0, comment: "", reset: 0
    }'
  }

  # Self-steal: the handshake comes from our own decoy site, so the SNI is our domain and resolves here.
  # firefox: "chrome" on cores before 26.11.9 is Chrome 133, which TSPU freezes above ~3 parallel connections
  # (XTLS/Xray-core#7131).
  reality_settings() {
    api GET server/getNewX25519Cert | jq -c --arg domain "$domain" --arg target "127.0.0.1:$decoy_port" \
      --arg short_id "$(openssl rand -hex 8)" '{
      show: false,
      xver: 0,
      target: $target,
      serverNames: [$domain],
      privateKey: .privateKey,
      shortIds: [$short_id],
      settings: { publicKey: .publicKey, fingerprint: "firefox", serverName: "", spiderX: "/" }
    }'
  }

  add_inbound() {
    jq -c --arg flag "$flag" --arg server_ip "$server_ip" '. + {
      remark: ($flag + " " + .remark),
      enable: true,
      listen: "",
      expiryTime: 0,
      total: 0,
      shareAddrStrategy: "custom",
      shareAddr: $server_ip,
      sniffing: { enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true }
    }' | api POST inbounds/add -H 'Content-Type: application/json' --data @- >/dev/null
  }

  jq -nc --argjson client "$(inbound_client xtls-rprx-vision)" --argjson reality "$(reality_settings)" --argjson port "$reality_port" '{
    remark: "VLESS Reality",
    port: $port,
    protocol: "vless",
    settings: { clients: [$client], decryption: "none", encryption: "none" },
    streamSettings: {
      network: "tcp",
      tcpSettings: { acceptProxyProtocol: false, header: { type: "none" } },
      security: "reality",
      realitySettings: $reality
    }
  }' | add_inbound
  [[ "$mode" == node ]] || return 0

  jq -nc --argjson client "$(inbound_client '')" --argjson reality "$(reality_settings)" --argjson port "$xhttp_port" '{
    remark: "XHTTP Reality",
    port: $port,
    protocol: "vless",
    settings: { clients: [$client], decryption: "none", encryption: "none" },
    streamSettings: {
      network: "xhttp",
      xhttpSettings: {
        path: "/api/v1/updates",
        host: "",
        mode: "stream-one",
        xPaddingBytes: "100-1000",
        xmux: {
          maxConcurrency: "16-32",
          maxConnections: 0,
          cMaxReuseTimes: 0,
          hMaxRequestTimes: "600-900",
          hMaxReusableSecs: "1800-3000",
          hKeepAlivePeriod: 45
        }
      },
      security: "reality",
      realitySettings: $reality
    }
  }' | add_inbound

  # BBR: Brutal beats it only above ~20 % loss, keeps its rate when a shared port fills and so floods it, and its
  # flat rate is easy to spot. udpHop advertises the hop range in links.
  jq -nc --argjson client "$(inbound_client '')" --argjson port "$hysteria_port" --arg domain "$domain" \
    --arg certificate_dir "$certificate_dir" --arg hop_ports "$hysteria_hop_ports" \
    --arg obfs "$(openssl rand -hex 16)" '{
    remark: "HY2",
    port: $port,
    protocol: "hysteria",
    settings: { clients: [$client], version: 2 },
    streamSettings: {
      network: "hysteria",
      hysteriaSettings: { version: 2, udpIdleTimeout: 60 },
      security: "tls",
      tlsSettings: {
        serverName: $domain,
        minVersion: "1.2",
        maxVersion: "1.3",
        alpn: ["h3"],
        certificates: [{
          certificateFile: ($certificate_dir + "/fullchain.pem"),
          keyFile: ($certificate_dir + "/privkey.pem"),
          ocspStapling: 3600,
          oneTimeLoading: false,
          usage: "encipherment",
          buildChain: false
        }],
        settings: { fingerprint: "firefox" }
      },
      finalmask: {
        udp: [{ type: "salamander", settings: { password: $obfs } }],
        quicParams: {
          congestion: "bbr",
          udpHop: { ports: $hop_ports, interval: "5-10" },
          initStreamReceiveWindow: 8388608,
          maxStreamReceiveWindow: 8388608,
          initConnectionReceiveWindow: 20971520,
          maxConnectionReceiveWindow: 20971520,
          maxIdleTimeout: 30,
          keepAlivePeriod: 10,
          disablePathMTUDiscovery: false,
          maxIncomingStreams: 1024
        }
      }
    }
  }' | add_inbound
}

# configure_subscription <host>: HTTPS (plain HTTP would leak every client key), the subscription page
# from config/sub-theme, link names, and client auto-setup from the RoscomVPN routing profiles, which the
# panel refreshes in the background: Happ and JSON subscriptions, Incy and Clash/Mihomo get split routing
# (Russian sites direct, ads blocked).
configure_subscription() {
  local settings routing=https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/refs/heads/main
  log "Subscription: HTTPS, page and client auto-setup"
  install -d /etc/x-ui/sub-theme
  install -m 644 "$root/config/sub-theme/index.html" /etc/x-ui/sub-theme/index.html
  # A segment that holds only the unlimited marker drops out, so unlimited clients see just the profile name.
  settings="$(api POST setting/all | jq -c --arg certificate_dir "$certificate_dir" --arg routing "$routing" '. + {
    subCertFile: ($certificate_dir + "/fullchain.pem"),
    subKeyFile: ($certificate_dir + "/privkey.pem"),
    subThemeDir: "/etc/x-ui/sub-theme/",
    subProfileMode: "builtin",
    remarkTemplate: "{{INBOUND}}|📊 {{TRAFFIC_LEFT}}|⏳ {{TIME_LEFT}}",
    subUpdates: 1,
    subEnableRouting: true,
    subRoutingRules: ($routing + "/HAPP/DEFAULT.JSON"),
    subJsonRoutingRules: ($routing + "/HAPP/DEFAULT.JSON"),
    subHappAutoDetect: true,
    subHappAutoConnect: true,
    subHappAutoConnectType: "lowestdelay",
    subHappSubExpire: true,
    subHappNotificationExpire: true,
    subHappExcludeRoutes: "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16",
    subHappExcludeApns: true,
    subIncyAppAutoDetect: true,
    subIncyEnableRouting: true,
    subIncyRoutingRules: ($routing + "/INCY/DEFAULT.JSON"),
    subClashEnable: true,
    subClashAutoDetect: true,
    subClashEnableRouting: true,
    subClashRules: ($routing + "/MIHOMO/default.yaml"),
    subClashRemoteDNS: true
  }')"
  api POST setting/update -H 'Content-Type: application/json' --data "$settings" >/dev/null
  set_subscription_base "$1" "$settings"
}

# set_subscription_base <host> <panel settings>: sets subscription_port and subscription_base, the link without the ID.
set_subscription_base() {
  subscription_port="$(jq -r .subPort <<<"$2")"
  subscription_base="https://$1:$subscription_port$(jq -r .subPath <<<"$2")"
}

# geodata changes restart the core and drop every connection, so the refresh runs once a night.
schedule_geodata() {
  log "Nightly geodata refresh"
  cat >/etc/systemd/system/vpn-geodata.service <<UNIT
[Unit]
Description=Refresh Xray geodata through the 3x-ui panel

[Service]
Type=oneshot
ExecStart=$root/install.sh update-geodata
UNIT
  cat >/etc/systemd/system/vpn-geodata.timer <<UNIT
[Unit]
Description=Refresh Xray geodata every night

[Timer]
OnCalendar=*-*-* 04:00 Europe/Moscow
Persistent=true

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now -q vpn-geodata.timer
  update_geodata
}

update_geodata() { api POST server/updateGeofile >/dev/null; }

# share_address <old ip> <new ip>: moves every inbound that hands out the old IP in subscriptions.
share_address() {
  local old="$1" new="$2" inbound id
  api GET inbounds/list |
    jq -c --arg old "$old" --arg new "$new" '.[] | select(.shareAddr == $old) | .shareAddr = $new' |
    while read -r inbound; do
      id="$(jq -r .id <<<"$inbound")"
      api POST "inbounds/update/$id" -H 'Content-Type: application/json' --data "$inbound" >/dev/null
      echo "inbound $id ($(jq -r .remark <<<"$inbound")): $old -> $new"
    done
}
