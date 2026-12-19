# VLESS REALITY VPN for Russia on 3x-ui

One command turns a fresh Debian or Ubuntu server into a VPN that works from Russia: VLESS REALITY over TCP (Vision)
and XHTTP, and Hysteria2, on the server's own domain, with Cloudflare WARP for OpenAI and Russian sites. Further
servers join one head panel and one subscription, people take personal subscriptions from a Telegram bot, the admins
get an hourly check from Russian networks, and a daily table ranks hosters in the Netherlands and Germany for the next
server.

[Hoster table](https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray/releases/latest)
· [![hosters](https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray/actions/workflows/hosters.yml/badge.svg)](https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray/actions/workflows/hosters.yml)

- **[Works from Russia](#what-a-node-gets)**: self-steal REALITY on the server's own domain and site, Vision on 443,
  XHTTP for networks that cut long sessions, Hysteria2 with obfuscation and port hopping, a fingerprint TSPU does not
  throttle.
- **[Split routing](#what-a-node-gets)** in every subscription: Russian sites direct from the device, ads blocked;
  OpenAI and Russian sites leave the server through WARP.
- **[Many servers, one subscription](#several-nodes-behind-a-head)**: nodes join a head panel with one command.
- **[Personal subscriptions through Telegram](#personal-subscriptions-through-telegram)**: one invite link, a client
  of their own for each person.
- **[Watch](#watch)**: hourly check of every exit from Russian home networks, node and login alerts, a morning report
  with the panel's database.
- **[Hoster table](#hoster-table)**: every NL/DE hoster ranked daily on how it opens from Russia, the path, terms.
- **[Bridge](#bridge)**: a server in Russia in front of the one abroad, for providers that block foreign addresses.
- **Hardened**: nftables, fail2ban, SSH by key on a random port, BBR, swap on small servers; the install survives a
  dropped SSH session.

## Install

As root on a fresh Debian 12/13 or Ubuntu 24.04 server whose domain's A record already points at it:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Efcolipt/bash-vless-reality-cloud-warp-xray/main/install.sh) node vpn.example.com
```

The script clones the repository into `/opt/vpn` and runs from there; the summary prints the panel's address, login
and the subscription link to open on the phone. Further commands run as `/opt/vpn/install.sh …`.

| Role | Arguments | What |
|---|---|---|
| `node` | `<domain> [ssh key]` | A VPN server. The usual choice. |
| `head` | `[ssh key]` | One panel and one subscription for several nodes, on its own small server. |
| `exit` | `<domain> <bridge ip> [ssh key]` | A server abroad that serves only its [bridge](#bridge); prints the link the bridge needs. |
| `bridge` | `<domain> <exit link> [ssh key]` | A server in Russia that users connect to; the rest goes on to the exit. |

With an SSH public key as the last argument (`"ssh-ed25519 AAAA… you@laptop"`) the server gets a new sudo user on a
random port, and root and password logins stop; the new access line is printed at once and kept in
`/root/vpn-ssh.txt`. Without it SSH stays as it is. The install runs as a systemd unit, the terminal only follows
`/root/vpn-install.log`: after a dropped session read the log from the hoster's console or after logging in again.

Options go before the command (`HEAD_IP=203.0.113.1 bash <(curl …) node …`):

| Variable | Default | Meaning |
|---|---|---|
| `HEAD_IP` | none | The head's IP: the panel answers only it and the subscription port stays closed. Set it on every node behind a head and on an exit. |
| `XRAY_VERSION` | `v26.6.27` | The Xray core. From 26.9.8 it refuses clients without an ML-KEM key share (see [Clients](#clients)). |
| `XUI_ACME_EMAIL` | none | Email for Let's Encrypt notices. |
| `SSH_USER`, `SSH_PORT` | random | The new SSH user and port, known before the session that started the install drops. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | none | A bridge probes its exit every 5 minutes and tells this chat when it stops or starts answering. |

**After a server's IP changes**, on the node and against the head:

```bash
/opt/vpn/install.sh share-address <old ip> <new ip>
XUI_API_TOKEN=<head token> /opt/vpn/install.sh share-address <old ip> <new ip> <head panel url>
```

**Update**: `git -C /opt/vpn pull && systemctl try-restart 'vpn-*.service'`; timers take the new scripts on their next
run. **Remove** the panel: `x-ui uninstall`.

## What a node gets

| Port | What |
|---|---|
| 443/tcp | VLESS + REALITY + Vision, the fastest profile. |
| 11849/tcp | VLESS + XHTTP + REALITY, for networks that cut long TCP sessions. |
| 11274/udp, 20000–50000/udp | Hysteria2 with salamander obfuscation and BBR; clients hop over the range. |
| random/tcp | 3x-ui panel, HTTPS. |
| 2096/tcp | Subscription, HTTPS. |
| 80/tcp | Let's Encrypt renewals. |

An exit and a bridge get VLESS REALITY on 443/tcp alone, the profile most like an ordinary HTTPS site; the exit takes
it only from its bridge and never opens 2096. With `HEAD_IP` the panel answers the head only and 2096 is closed.

- **Self-steal REALITY.** REALITY borrows the TLS handshake of the server's own site: Caddy serves a decoy page on
  127.0.0.1 with the domain's certificate, for any SNI, over HTTP/1.1 and HTTP/2 only (HTTP/3 would advertise a UDP
  port that is closed from outside). Clients send the server's domain as SNI, and a prober that is not a client gets
  the decoy site. Russia blocks the whole address of a server that shows another popular site's name as SNI.
- **One client, three profiles.** All inbounds share one client and one subscription, which hands out the server's
  IP, not its domain.
- **Client auto-setup.** The subscription carries split routing from
  [RoscomVPN](https://github.com/hydraponique/roscomvpn-routing), which the panel refreshes in the background:
  Russian sites go direct from the device, YouTube, Telegram and GitHub through the VPN, ads are blocked. Happ gets
  it as a header (plus autoconnect to the fastest server, local networks and Apple push outside the tunnel), Incy as
  an autorouting profile, Clash/Mihomo inside the YAML, JSON subscriptions embedded.
- **Routing on the server**, in order: private addresses and BitTorrent blocked; `anthropic.com`, `claude.ai`,
  `statsig.com`, `sentry.io`, `githubusercontent.com` direct (before the ad filter, which holds
  `statsig.anthropic.com`); ads blocked, plus runetfreedom's Russian ad list; OpenAI through Cloudflare WARP, which it
  does not refuse as it refuses many hosting addresses; what Russia blocks (`ru-blocked` in the panel's
  `geosite_RU.dat` / `geoip_RU.dat`) and Telegram direct, never through WARP; Russian sites (`geosite:category-ru`,
  `geoip:ru`) through WARP, since many refuse foreign hosting addresses. Spotify, Reddit, NVIDIA and others stay
  direct: through WARP they stall. WARP dials Cloudflare's IPv4 endpoint (by name the core can pick the AAAA, which
  never answers) and keeps the session alive every 25 s.
- **System.** Packages and the kernel upgraded first (the summary asks for a reboot when the kernel changed), BBR
  with fq and buffers sized for QUIC, MPTCP off (Go listens with it by default, and listening IPv4 MPTCP sockets gave
  remote root on unpatched kernels), a 1 GB swap file where there is none and the journal capped at 100 MB (the
  kernel killed Xray for memory on a 1 GB head), an nftables firewall that drops everything but SSH and the ports
  above, fail2ban on SSH, Xray pinned to `XRAY_VERSION`, geodata refreshed every night at 04:00 Moscow time (a refresh
  restarts the core, so it runs when nobody is online).

## Several nodes behind a head

The people's clients form the client group `users`: every member is on every shared inbound, and those inbounds are
read from the panel each time (the ones all members are on), never written down.

1. Install the head, and the node with `HEAD_IP` set to the head's address.
2. Join the node from your machine:
   `ssh <node> sudo cat /etc/x-ui/install-result.env | ssh <head> sudo /opt/vpn/install.sh join-node`.
   The head adds the node, its inbounds hand out the node's IP and come first in every subscription, the group's
   clients are attached (which restarts only the new node's core), and the installer's `admin` client goes.
3. Manage clients and inbounds on the head from then on: the head keeps its own copy of each inbound, and an edit
   made on the node never reaches the subscription.
4. A node that leaves: `install.sh drop-node <name>` on the head deletes its inbounds there and the node itself.
   Clients keep their other inbounds; the server is the hoster's to delete.

An exit of a bridge serves only its bridge: add it by hand (**Nodes → Add**), and it keeps `admin`. The head's
address is in every user's subscription link, so keep it off the servers that carry traffic.

Commands on the head reach the panel through `XUI_ACCESS_URL` and `XUI_API_TOKEN` in
`/etc/x-ui/install-result.env`; a head installed without this repository needs that file with an `admin` token
(`x-ui setting -getApiToken -tokenName repo -tokenScope admin`).

## Personal subscriptions through Telegram

One shared link spreads beyond the people it was meant for, and everyone behind it looks the same in the panel. With
the invite bot each person opens the invite link, presses Start and gets a subscription of their own, whose page holds
the QR code and one-tap import.

1. Create a bot with [@BotFather](https://t.me/BotFather). It is the admins' only bot too: `install.sh watch` turns
   the panel's own Telegram bot off and sends its messages through this one.
2. On the head: `INVITE_BOT_TOKEN=<token> /opt/vpn/install.sh invite-bot`. It prints the invite link,
   `https://t.me/<bot>?start=<code>`, to share with your people.

A new client gets a random name (`p-1a2b3c4d`), the group `users` with every shared inbound, and the person's
Telegram ID, so writing to the bot again (**Моя подписка**) returns the same subscription. Someone the panel does not
know gets nothing without the code. Running the command again keeps the code. A leaked link needs a new code: delete
`/etc/vpn-invite-bot.env` and run the command again. The old link stops giving out subscriptions, the given ones keep
working, and a stranger's client is disabled in the panel like any other.

## Watch

`install.sh watch` on the head, after the invite bot, which carries every message to the admins named in the panel's
Telegram settings (`tgBotChatId`).

- **Every hour** one picture, sent only when it changes:
  - every shared exit reached the way a client reaches it, HTTPS to port 443 with a two-segment request, through
    [Globalping](https://globalping.io) from every Russian home network it has probes in among the federal providers
    and in St Petersburg (MGTS, Quantum, Beeline, MTS, Rostelecom, Ufanet, Dom.ru, SkyNet, Citytelecom), then pinged
    from the same probes for the round trip and loss; the exit's node as the panel sees it (offline, Xray stopped);
    the exit's subnet in [Red Atlas](https://atlas.redline.ac) and its 16 KB cut test of the hoster on mobile
    networks (MTS, MegaFon), which Globalping has no probes on;
  - the subscription server reached from the same networks, and the links it hands out checked as a careful client
    would (VLESS REALITY with a public key, short ID and fingerprint, Vision over TCP, no unverified certificates);
  - each exit's address on the spam blocklists that answer the head (Barracuda, SpamCop, UCEPROTECT, PSBL), any SNI
    it serves outside its node's own domain, and whether the register of blocked sites
    ([runetfreedom](https://github.com/runetfreedom/russia-blocked-geosite)) lists the exit's domain;
  - through a client of each exit that the head runs for a moment (`watch`, in the people's group): whether ChatGPT
    and Claude serve its country, YouTube Premium is sold there, Google searches without a captcha, and the Mbit/s of
    a 1 MB download;
  - whose subscription has an end date or is off, who is online, the head's memory and disk.

  Timings, the online count and the head's load do not count as a change; loss does when most networks see it.
- **Every morning at 09:00 Moscow time** the same run sends the picture anyway, with a link to the hoster table and
  the panel's database as a file.
- **Every minute** the panel's node list: a node the panel cannot reach or whose Xray stopped, and its return.
- **As Red Atlas confirms it**, a status change of an exit's subnet, from its event stream for each exit's hoster.
- **Every login to the panel**, passed or failed, with the address it came from.

## Hoster table

Where to take the next server: every morning `.github/workflows/hosters.yml` runs `tools/hosters` and publishes
`hosters.md` and `hosters.json` as the release `hosters-<date>`; [`releases/latest`](https://github.com/Efcolipt/bash-vless-reality-cloud-warp-xray/releases/latest)
is always today's. It takes every hoster [Red Atlas](https://atlas.redline.ac/method/) or
[HosterGuide](https://github.com/TelegaVPN/hosterguide-bench) lists in the Netherlands or Germany, judges each on its
subnets there, and joins Red Atlas's measures from Russia with RIPEstat, the RIPE database, Globalping pings from
St Petersburg, PeeringDB, Russia's register of blocked addresses, Spamhaus DROP, FireHOL and the hosters' own terms
(`tools/hosters/facts.json`). The top of the table says how each check is scored and why a hoster is not ranked.

A fork builds its own with the workflow enabled; a `GLOBALPING_TOKEN` repository secret from a free Globalping account
keeps the pings off the runner's shared hourly limit.

## Bridge

Some providers block the address of a foreign server for their subscribers within days. A bridge is a node in Russia:
users connect to its Russian address, Russian sites (`geosite:category-ru`, `geoip:ru`) leave from it directly and see
a local address, and everything else, including what Russia blocks and Telegram, goes on to the exit over VLESS
REALITY. The exit keeps its own routing (WARP, exceptions). Providers block by address, and an address that carries
many users' traffic goes first, so the exit's address never reaches a subscription.

1. Install the exit with the bridge's IP and copy the link it prints. Its client `admin` is the bridge: keep it when
   the exit is attached to a head.
2. Install the bridge with that link, both with `HEAD_IP`, and attach both to the head like any node.
3. Attach the users to the bridge's inbound only.

Check from the bridge that the exit answers before moving users: some data centers filter foreign addresses too. When
the exit's address gets blocked anyway, give it a new one and put it into the `exit` outbound on the bridge's panel
(**Xray Configs → Outbounds**); users keep their subscription. A head reports a node that stops answering, not a bridge
whose path to the exit got blocked: install the bridge with `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` for that.

## Clients

Nodes pin Xray v26.6.27. From 26.9.8 REALITY refuses a ClientHello without an X25519MLKEM768 key share
([XTLS/Xray-core#7259](https://github.com/XTLS/Xray-core/issues/7259)), and some clients still send one: in December
2026 half the hellos on a node came from one address without it. The failure looks like `reality verification failed`
or `received real certificate` on the client, and the server logs nothing. Before raising `XRAY_VERSION`, count the
hellos without the key share on a live node.

Subscriptions carry the `firefox` fingerprint: `chrome` on cores before 26.11.9 is Chrome 133, which TSPU freezes
above about three parallel connections ([XTLS/Xray-core#7131](https://github.com/XTLS/Xray-core/issues/7131)).

- **Happ**, **v2rayNG**: current versions work with all three profiles.
- **Throne**: in **Preset Settings → TLS → Default Fingerprint** choose `firefox` (Throne's own fingerprint overrides
  the subscription); DNS cache on (optimistic, persistent); MTU 1400; mux off; log level warn. Throne updates have
  reset these settings before.
- **Hiddify, NekoBox, Karing, sing-box, mihomo**: work with v26.6.27. On a core from 26.9.8 they need sing-box 1.14.5 /
  1.15.0-alpha.14 (sing-box stripped the key share until 14.11.2026) or, in mihomo, `support-x25519mlkem768: true`
  under `reality-opts`.

## When users cannot connect

1. **The Xray version.** A panel update replaces the core with the newest one: set it back to `XRAY_VERSION` in
   **Overview → Xray → change version**.
2. **A blocked IP.** In Russia blocks hit addresses, not protocols: a blocked IP does not answer even the TCP handshake
   from the affected provider, or takes the handshake and the first segment of the ClientHello and nothing after it
   ([XTLS/Xray-core#7598](https://github.com/XTLS/Xray-core/discussions/7598)), so another SNI, protocol, fingerprint or
   port does not help. Signs: the node answers from abroad and other users stay connected, while every connection
   from the affected network times out; on the node `ss -ti` shows their connections with `bytes_received` equal to
   one MSS and nothing sent back. Get a new IP from the hoster from another /24 (whole subnets get blocked), point the
   domain's A record at it, run `share-address` on the node and against the head; clients with auto-update refresh the
   subscription themselves.

A Cloudflare CDN in front of the node does not help in Russia: since June 2025 the large providers cut connections to
Cloudflare addresses after about 16 KB.

## Pitfalls

- **Domain in the subscription.** TUN clients resolve it through the tunnel they are building, hang for 10 seconds
  and drop connections at random. The subscription hands out the IP.
- **DNS over HTTPS by name.** Xray resolves the DoH server's name through itself and loops. The template pins
  `dns.adguard-dns.com` in `dns.hosts`; `https://<ip>/dns-query` fails the certificate check.
- **Policy timeouts.** The default `uplinkOnly: 2` and `downlinkOnly: 5` cut downloads, streaming and XHTTP. The
  template sets both to 0.
- **`domainStrategy: IPIfNonMatch`** resolves every domain for the rules and pins a single CPU. The template uses
  `AsIs`.
- **IPv6 first.** Hoster IPv6 can answer ping yet take a second per TCP connect (seen on Aeza), and a direct outbound
  that races IPv6 first then delays every new connection. The template's `direct` uses `UseIPv4v6`.
- **Mux** breaks Vision. XHTTP's `xmux` is a different thing and needs `hKeepAlivePeriod` above 0.
- **Restarting x-ui** drops every connection.

## Layout

| Path | What |
|---|---|
| `install.sh` | Entry point: the roles, `share-address`, `join-node`, `drop-node`, `invite-bot`, `watch`, and what the timers and services run. |
| `lib/system.sh` | Packages, kernel tuning, SSH, firewall, fail2ban, timers and services, the Telegram Bot API call. |
| `lib/panel.sh` | 3x-ui install and API: Xray core, WARP or bridge routing, inbounds, subscription, geodata, share address. |
| `lib/decoy.sh` | Caddy decoy site for self-steal REALITY. |
| `lib/head.sh` | The people's client group, the shared inbounds read from the panel, a node joining and leaving the head. |
| `lib/invite.sh` | The invite bot: one shared Telegram link that gives each person a subscription of their own. |
| `lib/watch.sh` | The admins' messages: the hourly check, the morning report with the database, node and login alerts. |
| `lib/monitor.sh` | A bridge's exit check and its Telegram message. |
| `tools/hosters/` | Go command that builds the hoster table, published daily by `.github/workflows/hosters.yml`. |
| `tests/run.sh` | The watch, a bridge's exit check and `share-address` against canned answers; `.github/workflows/shell.yml` runs it on Debian 12 for every pull request that touches the scripts. |
| `config/xray-template.json` | Routing, DNS, policy and outbounds; the WARP outbound is added at install. |
| `config/sysctl.conf` | Kernel network settings. |
| `config/caddy/Caddyfile`, `config/decoy/index.html` | Decoy site on 127.0.0.1. |
| `config/sub-theme/index.html` | Subscription page: status, usage, one-tap import into Happ, v2rayNG, Hiddify and Clash, the link with a copy button; Russian or English by the browser. Title, announcement and support link come from the panel settings. |
