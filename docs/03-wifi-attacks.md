# 03 — Wi-Fi attack modules (recon, WPS, jammer, MITM)

Status board:

- [x] `attacks/recon.py` — wifi scan, network scan, (bt scan delegated)
- [x] `attacks/wps.py` — monitor-mode mgmt, pixie dust, PIN brute force
- [x] `attacks/jammer.py` — deauth flood, beacon flood
- [x] `attacks/mitm.py` — ARP spoof orchestration + sslstrip + iptables
- [x] `tools/bundled_arpspoof.py` — stdlib raw-socket fallback engine
- [x] `tools/sslstrip.py` — stdlib minimal proxy fallback
- [ ] Device verification (T-03 … T-05)

## Spec

### recon.py
- `wifi_scan`: `termux-wifi-scaninfo` (Termux:API) → parse JSON → cache →
  findings. airodump fallback when root. Otherwise manual-entry advisory.
- `network_scan`: derives subnet from `ip route` default gateway;
  `nmap -sn`; parses hosts/MACs; optional `nmap -sT --top-ports 200` on a
  chosen host. Results cached (`config.save_scan`).
- Everything cached into `~/.redops/last_scan.json` for one-click target
  picking by other wizards.

### wps.py
- `ensure_monitor`: root-only; `ip link down` → `iw dev set type monitor` →
  `ip link up`; verifies via `iw dev <i> info`; `iwconfig mode monitor`
  fallback; tracks in `App.mon_interfaces` for restore on shutdown.
- `pixie_dust(bssid, ch, iface, secs)`:
  1. monitor + `iw dev ... set channel <ch>`
  2. `hcxdumptool -i <iface> -o cap.pcapng --enable_error_fixtures` for N s
     (channel set via iw, no hcxdumptool flag dependency)
  3. convert: `hcxpcaptool -o pixie.ess` (fallback `hcxpcapngtool`)
  4. `pixiewps -e pixie.ess`; PIN extracted via regex
     `WPS PIN: 'NNNNNNNN'` → `session.finding("wps", ...)`
  5. Missing pixiewps → advise reaver PIN attack (logged).
- `wps_pin(bssid, ch, iface, engine, timeout)`:
  `reaver -i <iface> -b <bssid> -c <ch> -vv -d <delay>` (preferred) or
  `bully -c <ch> -d 3 <bssid> <iface>`; runs until cancelled/timeout;
  PIN regex parsed from output tail.

### jammer.py
- `deauth`: `aireplay-ng --deauth 0 -a <bssid> [-c <victim>] <iface>`;
  duration 0 = until cancelled (runner timeout kills it otherwise).
  Broadcast mode kicks all clients; `-c` targets one victim.
- `beacon_flood`: `mdk3 <iface> b [-n <ssid>]` when mdk3 exists, else skip.

### mitm.py
- Engine order: `arpspoof -i <i> -t <target> -r <gw>` (dsniff) →
  bundled raw-socket spoofer → bettercap eval script.
- SSLStrip: bundled proxy on `attack.mitm_port` (default 8080) + iptables
  `PREROUTING --rport 80 REDIRECT` when root+iptables available; rule
  removed in `finally`.
- Non-root → degraded finding recorded (raw sockets need root on Android).

## Acceptance criteria

- [x] Every engine invocation goes through `runner` (cancel-safe).
- [x] Monitor-mode interfaces always restored on shutdown.
- [x] PIN recovery (pixie or brute) lands in findings + `kv` + session TXT.
- [ ] On device: deauth actually disconnects a victim (T-04).
- [ ] On device: pixie dust recovers a PIN on a WPS-enabled router (T-03).

## Known follow-ups

- Pixie dust currently captures on the AP channel only; multi-channel
  capture (honeypot-style) is a v0.2 candidate.
- ~~dnsspoof integration not wired~~ DONE 2026-12-21: `bundled_dnsspoof.py`
  is wired into the MITM wizard; the wizard now defaults to a FULL DNS
  hijack (`*` rule -> our IP) with no manual rule entry.
- consider `--deauth <count>` semantics if users want finite floods without
  timer (currently duration-based via runner timeout).

## One-click automation (2026-12-21)

All wizards are now prompt-free by design (user directive: automate
everything that can be automated):

- interface: auto-picked (wifi-name preference); prompt only if none exists
- AP target: cached scan -> auto scan -> strongest WPS-capable AP;
  frequency-in-MHz normalised to channel 1-14; BSSID typing is last resort
- gateway: auto-detected via `ip route`
- MITM victim: auto-picked from the kernel neighbour/ARP table
  (`recon.live_hosts`), typed IP only as last resort
- WPS: pixie dust first, automatic fallback to online brute force with a
  config budget (`attack.wps_pin_minutes`)
- recon: runs wifi + network + bluetooth scans, skips what is unavailable
- manual typing now only ever happens as a true last resort
