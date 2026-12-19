# VPN on 3x-ui

## Install

As root on a fresh Debian 12/13 or Ubuntu 24.04 server.

**Node**, a VPN server. Point the domain's A record at the server first:

```bash
apt-get update && apt-get install -y git && git clone --depth 1 https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray.git /opt/vpn && /opt/vpn/install.sh node vpn.example.com "ssh-ed25519 AAAA... you@laptop"
```

**Exit and bridge**, a node abroad that only a node in Russia talks to (see [Bridge](#bridge)). The exit first, with
the bridge's IP; it prints the link the bridge needs:

```bash
apt-get update && apt-get install -y git && git clone --depth 1 https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray.git /opt/vpn && /opt/vpn/install.sh exit de.example.com <bridge ip> "ssh-ed25519 AAAA... you@laptop"
apt-get update && apt-get install -y git && git clone --depth 1 https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray.git /opt/vpn && /opt/vpn/install.sh bridge ru.example.com "vless://…@exit-ip:443?security=reality&…" "ssh-ed25519 AAAA... you@laptop"
```

**Head**, one subscription for several nodes (optional, on its own small server):

```bash
apt-get update && apt-get install -y git && git clone --depth 1 https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray.git /opt/vpn && /opt/vpn/install.sh head "ssh-ed25519 AAAA... you@laptop"
```

**After a server's IP changes**, on the node and against the head:

```bash
sudo /opt/vpn/install.sh share-address <old ip> <new ip>
XUI_API_TOKEN=<head token> /opt/vpn/install.sh share-address <old ip> <new ip> <head panel url>
```

The SSH key is optional. With it the server gets a new sudo user on a random port, and root and password logins
stop working; the new access line is printed at once and kept in `/root/vpn-ssh.txt`. Without it SSH stays as it is.

The install runs as a systemd unit and the terminal only follows `/root/vpn-install.log`, so a dropped SSH session
does not stop it: read the log from the hoster's console or after logging in again.

Optional variables, set before the command (`HEAD_IP=203.0.113.1 /opt/vpn/install.sh node …`):

| Variable | Default | Meaning |
|---|---|---|
| `XRAY_VERSION` | `v26.6.27` | Xray core the panel runs. From 26.9.8 it refuses clients whose hello has no ML-KEM key share (see [Clients](#clients)). |
| `XUI_ACME_EMAIL` | none | Email for Let's Encrypt notices. |
| `SSH_USER`, `SSH_PORT` | random | The new SSH user and port, so you know them before the session that started the install drops. |
| `HEAD_IP` | none | The head's IP: the node's panel answers only it, and the subscription port stays closed. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | none | A bridge probes its exit every 5 minutes and tells this chat when the exit stops or starts answering. |

## What a node gets

| Port | What |
|---|---|
| 443/tcp | VLESS + REALITY + Vision, the fastest profile. |
| 11849/tcp | VLESS + XHTTP + REALITY, for networks that cut long TCP sessions. |
| 11274/udp, 20000–50000/udp | Hysteria2 with salamander obfuscation and BBR; clients hop over the range. |
| random/tcp | 3x-ui panel, HTTPS. |
| 2096/tcp | Subscription, HTTPS. |
| 80/tcp | Let's Encrypt renewals. |

An exit and a bridge get VLESS REALITY on 443/tcp alone, the profile that looks most like an ordinary HTTPS site;
the exit takes it only from its bridge and never opens 2096. With `HEAD_IP` the panel port is open to the head only
and 2096 is closed; without it the panel answers everyone, so set it on an exit. Port 80 stays open for certificate
renewals.

- **Self-steal REALITY.** REALITY borrows the TLS handshake of the server's own site: Caddy serves a decoy page on
  127.0.0.1 with the domain's certificate, for any SNI, over HTTP/1.1 and HTTP/2 only (HTTP/3 would advertise a UDP
  port that is closed from outside). Clients send the server's domain as SNI, it resolves to this
  server, and a prober that is not a client gets the decoy site.
- **One client, three profiles.** All inbounds share the client `admin` and one subscription; the subscription
  hands out the server's IP, not its domain.
- **Client auto-setup.** The subscription carries split routing from
  [RoscomVPN](https://github.com/hydraponique/roscomvpn-routing), which the panel refreshes in the background:
  Russian sites go direct from the user's device, YouTube, Telegram and GitHub through the VPN, ads are blocked.
  Happ gets it as a header (plus autoconnect to the fastest server, local networks and Apple push outside the
  tunnel), Incy as an autorouting profile, Clash/Mihomo inside the YAML, JSON subscriptions embedded.
- **Routing on the server**, in order: private addresses and BitTorrent blocked; `anthropic.com`, `claude.ai`,
  `statsig.com`, `sentry.io`, `githubusercontent.com` direct (before the ad filter, which contains
  `statsig.anthropic.com`); ads blocked, plus runetfreedom's Russian ad list; OpenAI through Cloudflare WARP,
  because it refuses many hosting addresses; what Russia blocks (`ru-blocked` in the panel's `geosite_RU.dat` /
  `geoip_RU.dat`) and Telegram direct, never through WARP; Russian sites (`geosite:category-ru`, `geoip:ru`) through
  WARP, because many of them refuse foreign hosting addresses. Spotify, Reddit, NVIDIA and others stay direct: through
  WARP they time out or stall.
  WARP dials Cloudflare's IPv4 endpoint: by name the core can pick the AAAA, which never answers.
- **System.** Packages and the kernel upgraded first (the summary asks for a reboot when the kernel changed), BBR
  with fq and buffers sized for QUIC, MPTCP off (Go listens with it by default, and listening IPv4 MPTCP sockets
  gave remote root on unpatched kernels), a 1 GB swap file where there is none and the journal capped at 100 MB
  (the kernel killed Xray for memory on a 1 GB head), an nftables firewall that drops everything but SSH and the ports above,
  fail2ban on SSH, Xray pinned to `XRAY_VERSION`, geodata refreshed every night at 04:00
  Moscow time (a refresh restarts the core, so it runs when nobody is online).

## Several nodes behind a head

The people's clients form the client group `users`: every member is on every shared inbound, and those inbounds are
read from the panel each time (the ones all members are on), never written down.

1. Install the head with the command above, and the node with `HEAD_IP` set to the head's address.
2. Join the node from your machine:
   `ssh <node> sudo cat /etc/x-ui/install-result.env | ssh <head> sudo /opt/vpn/install.sh join-node`
   The head adds the node, its inbounds hand out the node's IP and come first in every subscription, the group's
   clients are attached (which restarts only the new node's core), and the installer's `admin` client goes.
3. Manage clients and inbounds on the head from then on: the head keeps its own copy of each inbound, and an edit
   made on the node never reaches the subscription.
4. A node that leaves: `install.sh drop-node <name>` on the head deletes its inbounds there and the node itself.
   Clients keep their other inbounds; the server is the hoster's to delete.

An exit of a [bridge](#bridge) serves only its bridge, so it is added by hand (**Nodes → Add**) and keeps `admin`.
The head's address is in every user's subscription link, so keep it off the servers that carry traffic.

Commands on the head reach the panel through `XUI_ACCESS_URL` and `XUI_API_TOKEN` in
`/etc/x-ui/install-result.env`; a head installed without this repo needs that file with an `admin` token
(`x-ui setting -getApiToken -tokenName repo -tokenScope admin`).

## Personal subscriptions through Telegram

One shared subscription link spreads beyond the people it was meant for, and everyone behind it looks the same in
the panel. With the invite bot each person takes a client of their own: open the invite link, press Start, get the
subscription link, whose page holds the QR code and one-tap import.

1. Create a bot with [@BotFather](https://t.me/BotFather). It is the admins' only bot too: `install.sh watch`
   turns the panel's own Telegram bot off and sends its messages through this one.
2. On the head: `INVITE_BOT_TOKEN=<token> /opt/vpn/install.sh invite-bot`. It prints the invite link,
   `https://t.me/<bot>?start=<code>`: share it with your people.

A new client gets a random name (`p-1a2b3c4d`), the group `users` with every shared inbound, and the person's
Telegram ID, so writing to the bot again (the **Моя подписка** button) returns the same subscription. Someone the panel does not know gets nothing without the code. Running the command
again keeps the code. A leaked link needs a new code: delete `/etc/vpn-invite-bot.env` and run the command again. The
old link then stops giving out subscriptions, the given ones keep working, and a stranger's client is disabled in the
panel like any other.

## Watch

`install.sh watch` on the head, after the invite bot, which carries every message to the admins named in the panel's
Telegram settings (`tgBotChatId`). It turns the panel's own Telegram bot off, so the admins have one bot.

- **Every hour**, one picture, sent only when it changes:
  - every shared exit reached the way a client reaches it, HTTPS to port 443 with a two-segment request, through
    [Globalping](https://globalping.io) from every Russian home network it has probes in among the federal providers
    and in St Petersburg (MGTS, Quantum, Beeline, MTS, Rostelecom, Ufanet, Dom.ru, SkyNet, Citytelecom), then pinged
    from the same probes for the round trip and loss; the exit's node as the panel sees it (offline, Xray stopped);
    the exit's subnet in [Red Atlas](https://atlas.redline.ac);
  - the subscription server reached from the same networks, and the links it hands out checked as a careful client
    would (VLESS REALITY with a public key, short ID and fingerprint, Vision over TCP, no unverified certificates);
  - each exit's address on the spam blocklists that answer the head (Barracuda, SpamCop, UCEPROTECT, PSBL), and any
    SNI it serves that is not under its node's own domain: Russia blocks the whole address of a server that shows
    another popular site's name;
  - Red Atlas's 16 KB cut test of each exit's hoster on mobile networks (MTS, MegaFon), which Globalping has no
    probes on;
  - whether the register of blocked sites ([runetfreedom](https://github.com/runetfreedom/russia-blocked-geosite))
    lists an exit's domain, which is the SNI of every handshake;
  - whose subscription has an end date or is off, who is online, the head's memory and disk;
  - through a client of each exit that the head runs for a moment (`watch`, in the people's group), whether ChatGPT and
    Claude serve its country, YouTube Premium is sold there, Google searches without a captcha, and the Mbit/s of a
    1 MB download, which proves the tunnel carries bulk. Netflix is not asked: a guest's page no longer tells.

  Timings, the online count and the head's load do not count as a change; loss does when most networks see it.
- **Every morning at 09:00 Moscow time** the same hourly run sends the picture anyway, with a link to the hoster
  table and the panel's database as a file.
- **Every minute** the panel's node list: a node the panel cannot reach or whose Xray stopped, and its return, are
  told at once. The panel checks its nodes every 5 s but tells only its own bot and its web page.
- **As Red Atlas confirms it**, a status change of an exit's subnet, from its event stream for each exit's hoster; the
  hourly picture shows Red Atlas's verdict but leaves telling its change to the stream.
- **Every login to the panel**, passed or failed, with the address it came from, as the panel logs it.

## Hoster table

Where to take the next exit: every morning `.github/workflows/hosters.yml` runs `tools/hosters` and publishes the
table as a release (with a `GLOBALPING_TOKEN` repository secret from a free Globalping account, the pings count
against that account instead of the runner's shared address), `hosters-<date>`, with `hosters.md` and `hosters.json` attached; `releases/latest` is always
today's. Every hoster Red Atlas or HosterGuide lists in the Netherlands or Germany is in it, judged only on its subnets
that MaxMind (through RIPEstat) places there, since a hoster in several countries has most of them elsewhere.

The sources: [Red Atlas](https://atlas.redline.ac/method/) (TLS and SSH handshakes to live addresses of every /24 from
RIPE Atlas and Globalping probes in Russia, the 16 KB cut test from its mobile points, 30 days of history, cities),
[HosterGuide](https://github.com/TelegaVPN/hosterguide-bench) (users' reviews, its VPN verdict, unlock and hardware
scores, traffic policy, payment, price, promo codes and trials), RIPEstat (location, BGP neighbours, RPKI), the RIPE
database (registration, leased or seized ranges, geofeeds), Globalping (ping and loss from St Petersburg home networks),
PeeringDB (internet exchanges), Russia's register of blocked addresses as antifilter.download sums it up, Spamhaus DROP
and FireHOL's abusers of the last 30 days. Where two sources tell the same fact, the score counts their agreement: a
subnet is clean only when both Red Atlas's measure and the register find it so, and placed in the two countries by the
share of MaxMind, the registration and the geofeed that say so.

A hoster with a 16 KB cut on any network Red Atlas tried, with a subnet or network on Spamhaus DROP, measured in the two
countries on fewer than 20 subnets or half of them (and at least five, Red Atlas's own rule for showing a share), or
not measured by Red Atlas at all is listed under **Not ranked** with the reason. The rest get a score out of 100: each
check spreads the day's hosters from its worst value to its best (an unknown one counts as the worst) and adds its
weight. Opening from Russia, 36: the share of live addresses that open (18, the lower end of its 95 % interval), the
subnets clean by both sources of blocks (9), the worst day in 30 (5), the 7-day trend (4). The path, 16: ping (8), loss
(4), internet exchanges (4). How services see the addresses, 20: registration abroad, not leased or seized (5), location
agreement (5), no FireHOL abusers (5), HosterGuide's unlock score where its benchmark ran (5). Routing, 6: transits
into Russia (3), RPKI (3). Terms and users, 22: price (5), traffic policy (7), ways to pay from Russia (3), HosterGuide's
hardware score where benchmarked (2), its users' reviews (5). A term neither Red Atlas nor HosterGuide knows comes from
`tools/hosters/facts.json`: what was read on the hoster's own pages (price, traffic policy, payment, KYC, IP change,
hourly billing, VPN in the terms), each with its page and day, refreshed by hand; its prices are turned into rubles at
the Bank of Russia's rate of the day. The VPN column, HosterGuide's editors' word or the hoster's terms, is shown, not
scored.

## Bridge

Some providers block the address of a foreign server for their subscribers within days. A bridge is a node in
Russia: users connect to its Russian address, Russian sites (`geosite:category-ru`, `geoip:ru`) leave from it
directly and see a local address, and everything else, including what Russia blocks and Telegram, goes on to the exit
node over VLESS REALITY. The exit keeps its own routing (WARP, exceptions).

Providers block by address, whatever the SNI, and an address that carries many users' traffic goes first. So the
exit's address must never reach a subscription: users get the bridge, and the exit answers the bridge alone.

1. Install the exit with the bridge's IP and copy the link it prints (see [Install](#install)). Its client `admin`
   is the bridge: keep it when the exit is attached to a head.
2. Install the bridge with that link, both with `HEAD_IP`, and attach both to the head like any node.
3. Attach the users to the bridge's inbound only.

Check from the bridge that the exit answers before moving users: some data centers filter foreign addresses
too. When the exit's address gets blocked anyway, give it a new one and put it into the `exit` outbound on
the bridge's panel (**Xray Configs → Outbounds**); users keep their subscription.

A head reports a node that stops answering (enable `node.down` in its Telegram bot), not a bridge whose path to
the exit got blocked: install the bridge with `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`, and it probes the exit
every 5 minutes and writes to that chat when the exit stops or starts answering.

## Clients

Nodes pin Xray v26.6.27. From 26.9.8 REALITY refuses a ClientHello without an X25519MLKEM768 key share
([XTLS/Xray-core#7259](https://github.com/XTLS/Xray-core/issues/7259)), and some clients still send one: in
December 2026 half the hellos on a node came from one address without it. The failure looks like
`reality verification failed` or `received real certificate` on the client, and the server logs nothing. Before
raising `XRAY_VERSION`, count the hellos without the key share on a live node.

Subscriptions carry the `firefox` fingerprint: `chrome` on cores before 26.11.9 is Chrome 133, which TSPU freezes
above about three parallel connections ([XTLS/Xray-core#7131](https://github.com/XTLS/Xray-core/issues/7131)).

- **Happ**, **v2rayNG**: current versions work with all three profiles.
- **Throne**: in **Preset Settings → TLS → Default Fingerprint** choose `firefox` (Throne's own fingerprint
  overrides the subscription); turn the DNS cache on (optimistic, persistent); MTU 1400; mux off; log level warn.
  Throne updates have reset these settings before.
- **Hiddify, NekoBox, Karing, sing-box, mihomo**: work with v26.6.27. On a core from 26.9.8 they need sing-box
  1.14.5 / 1.15.0-alpha.14 (sing-box stripped the key share until 14.11.2026) or, in mihomo,
  `support-x25519mlkem768: true` under `reality-opts`.

## When users cannot connect

**Check the Xray version first.** A panel update replaces the core with the newest one. Set it back to
`XRAY_VERSION` in the panel: **Overview → Xray → change version**.

**Then check whether the IP is blocked.** In Russia blocks hit addresses, not protocols: a blocked IP does not
answer even the TCP handshake from the affected provider, or it takes the handshake and the first segment of the
ClientHello and nothing after it ([XTLS/Xray-core#7598](https://github.com/XTLS/Xray-core/discussions/7598)). So
changing SNI, protocol, fingerprint or port does not help. Signs: the node answers from abroad and other users stay
connected, while every connection from the affected network times out; on the node `ss -ti` shows their
connections with `bytes_received` equal to one MSS and nothing sent back. Then:

1. Get a new IP from the hoster, from another /24: whole subnets get blocked.
2. Point the domain's A record at it.
3. Run `share-address` on the node and against the head (see [Install](#install)).
4. Users refresh their subscription; clients with auto-update do it themselves.

A Cloudflare CDN in front of the node does not help in Russia: since June 2025 the large providers cut
connections to Cloudflare addresses after about 16 KB.

## Pitfalls

- **Domain in the subscription.** TUN clients resolve it through the tunnel they are building, hang for
  10 seconds and drop connections at random. The subscription hands out the IP.
- **DNS over HTTPS by name.** Xray resolves the DoH server's name through itself and loops. The template pins
  `dns.adguard-dns.com` in `dns.hosts`; `https://<ip>/dns-query` fails the certificate check.
- **Policy timeouts.** The default `uplinkOnly: 2` and `downlinkOnly: 5` cut downloads, streaming and XHTTP. The
  template sets both to 0.
- **`domainStrategy: IPIfNonMatch`** resolves every domain for the rules and pins a single CPU. The template uses
  `AsIs`.
- **IPv6 first.** Hoster IPv6 can answer ping yet take a second per TCP connect (seen on Aeza), and a direct
  outbound that races IPv6 first then delays every new connection. The template's `direct` uses `UseIPv4v6`.
- **Mux** breaks Vision. XHTTP's `xmux` is a different thing and needs `hKeepAlivePeriod` above 0.
- **Restarting x-ui** drops every connection.

To remove the panel: `x-ui uninstall`.

## Layout

| Path | What |
|---|---|
| `install.sh` | Entry point: `node`, `exit`, `bridge`, `head`, `share-address`, `join-node`, `drop-node`, `invite-bot`, `watch`, and what the timers and services run. |
| `lib/monitor.sh` | A bridge's exit check and its Telegram message. |
| `lib/head.sh` | The people's client group, the shared inbounds read from the panel, a node joining and leaving the head. |
| `lib/invite.sh` | The head's invite bot: one shared Telegram link that gives each person a subscription of their own. |
| `lib/watch.sh` | The admins' messages: the hourly check from Russian networks, the morning report with the database, panel logins. |
| `tools/hosters/` | Go command: the daily table of hosters in the Netherlands and Germany, published as a daily release by `.github/workflows/hosters.yml`. |
| `tests/run.sh` | The watch, a bridge's exit outbound and exit check, and `share-address` against canned answers; `.github/workflows/shell.yml` runs it on Debian 12 for every pull request that touches the scripts. |
| `lib/system.sh` | Packages, kernel tuning, SSH, firewall, fail2ban, the Telegram Bot API call. |
| `lib/panel.sh` | 3x-ui install and API: Xray core, WARP or bridge routing, inbounds, subscription, geodata, share address. |
| `lib/decoy.sh` | Caddy decoy site for self-steal REALITY. |
| `config/xray-template.json` | Routing, DNS, policy and outbounds; the WARP outbound is added at install. |
| `config/sysctl.conf` | Kernel network settings. |
| `config/caddy/Caddyfile` | Decoy site on 127.0.0.1. |
| `config/decoy/index.html` | Decoy page. |
| `config/sub-theme/index.html` | Subscription page: status, usage, one-tap import into Happ, v2rayNG, Hiddify and Clash, the link with a copy button; Russian or English by the browser. Title, announcement and support link come from the panel settings. |
