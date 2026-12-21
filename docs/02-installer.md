# 02 — Installer & setup flow

Status board:

- [x] `redops/installer.py` — streams `install.sh` into the session log
- [x] `install.sh` — tiered installer, repo-verified against packages.termux.dev
      on 2026-12-21 (the date of the big Termux repo reorganisation)
- [x] Menu wiring: option 9 / `--setup` flag (asks fast vs. full)
- [x] Bundled fallbacks: `bundled_arpspoof.py`, `bundled_dnsspoof.py`,
      `sslstrip.py` replace dead dsniff
- [ ] Device verification (T-02)

## Why the old installer spammed "not in repo"

Verified against the live apt indexes (2026-12-21):

- Termux split its packages across repos: `termux-main`, `termux-main-21`,
  `termux-root` (subscribe with `pkg install root-repo`), `termux-x11`,
  `termux-unstable`, `termux-science`, `termux-games`.
- `termux-root` contains: iptables, tcpdump, iw, wireless-tools,
  wpa-supplicant, pixiewps, arp-scan, macchanger, …
- `termux-main` contains: nmap, net-tools, dnsutils, termux-api, git, curl,
  clang, make, autoconf, … (all build deps).
- REMOVED from every repo: aircrack-ng (officially dropped), reaver, bully,
  hcxdumptool, hcxtools, dsniff, bettercap, mdk3, bluez (even termux-api
  has no bluetooth command — PR #187 still open).

## Spec (v0.2)

### Tier 1 — repo packages (default, `bash install.sh`, ~2-5 min)

| Package | Repo | Purpose | Fallback if missing |
|---------|------|---------|---------------------|
| nmap | main | recon | manual IP entry |
| net-tools | main | interface info | `ip` (iproute2) |
| dnsutils | main | DNS recon | bundled resolver |
| termux-api | main | wifi scan | manual target entry |
| iproute2 | main | interface control | warn |
| git/curl/wget | main | source builds | warn |
| iptables | root | sslstrip redirect | sslstrip runs w/o redirect |
| tcpdump | root | packet capture | warn |
| iw | root | monitor mode | iwconfig attempt, else warn |
| wireless-tools | root | iwconfig fallback | warn |
| wpa-supplicant | root | supplicant | warn |
| pixiewps | root | offline WPS PIN recovery | pixie disabled |

### Tier 2 — source builds (`bash install.sh --full`, +10-40 min)

| Tool | Source | Notes |
|------|--------|-------|
| aircrack-ng 1.7 | download.aircrack-ng.org tarball, GitHub release mirror | sbin→bin symlinks created |
| reaver | github.com/t6x/reaver-wps-fork-t6x | maintained fork |
| bully | github.com/dvidster/bully | WPS alternative |
| hcxdumptool | github.com/ZerBecker/hcxdumptool | pixie capture |
| hcxtools | github.com/ZerBecker/hcxtools | conversion chain |
| bluez | github.com/bluez/bluez (meson, -Dudev=false) | EXPERIMENTAL — ell/udev missing upstream |

### Tier 3 — bundled stdlib fallbacks (nothing to install)

| Replacement | File | Covers |
|-------------|------|--------|
| ARP spoofer | `redops/tools/bundled_arpspoof.py` | dsniff arpspoof (needs root) |
| DNS spoofer | `redops/tools/bundled_dnsspoof.py` | dsniff dnsspoof (needs root, UDP/53) |
| SSL strip | `redops/tools/sslstrip.py` | sslstrip proxy |

## install.sh behaviour

1. `pkg update` (best effort) → subscribe `root-repo` if iptables absent.
2. Install tier-1 packages one by one; failures are `[MISS]`, never fatal.
3. `--full`: install build deps, then source builds into `$HOME/redops-build`,
   symlink airodump/aireplay/airmon/airbase from `$PREFIX/sbin` into
   `$PREFIX/bin` (sbin is NOT on Termux PATH).
4. Verification pass prints `[OK]/[MISS]` per critical tool.
5. Notes: root requirements, Termux:API app, bluez experimental, ollama hint.

## Acceptance criteria

- [x] Installer never aborts on a single package failure (per-pkg capture).
- [x] Only packages verified present in a live repo index are installed by
      default — no more guaranteed "not in repo" noise.
- [x] After setup, `sysinfo.collect(force=True)` refreshes the capability
      cache so menus immediately reflect new tools.
- [x] Source-build failures recorded as `[MISS]`, module degrades gracefully.
- [ ] On device: tier 1 installs clean, `--full` builds succeed or degrade
      with clear messages (verify T-02).

## Notes for future work

- If bluez source build fails on-device (missing ell), the BT module stays
  degraded — acceptable. Alternative: termux-api bluetooth PR #187 merge.
- mdk3 stays dropped: deauth/jammer is covered by aireplay-ng.
- aircrack-ng tarball URL: `https://download.aircrack-ng.org/aircrack-ng-1.7.tar.gz`
  with GitHub release as mirror (download server occasionally corrupts).
