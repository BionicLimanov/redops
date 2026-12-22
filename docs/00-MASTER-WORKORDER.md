# 00 — MASTER WORK ORDER (RedOps)

> **Resume protocol for AI agents / developers:** read this file first, then
> the module work order matching the task. Each module file contains scope,
> spec, acceptance criteria and a status board. Update the status board in
> the file you touch, and append to the decision log below. Do not rewrite
> completed sections; add notes instead.

## Project identity

- **Name:** RedOps — one-click red team toolkit
- **Target runtime:** Termux on Android (target device: Android 16)
- **Language:** Python 3, **stdlib only** (no pip dependencies by design)
- **CLI language:** English (user decision 2026-12-21)
- **Entry point:** `redops.py` → `redops/cli.py`
- **Repository:** https://github.com/BionicLimanov/redops (branch `main`;
  the device installs/updates via `git clone` / `git pull`)
- **Session logs:** `logs/SESS_<timestamp>_OP.txt` (one file per session)

## Target device profile (confirmed 2026-12-21)

- **Device:** Infinix GT 30 Pro
- **SoC:** MediaTek Dimensity 8350
- **OS:** XOS on Android (user reports Android 16)
- **Root:** unknown — stock XOS normally ships unrooted. Confirm with
  `python3 redops.py --diagnose` (task T-00) before promising attack results.
- **Implications:**
  * Internal MediaTek WiFi: monitor mode without root is unlikely →
    pixie dust / deauth / ARP MITM degrade unless rooted (Magisk) or a
    supported USB OTG adapter is used.
  * Bluetooth: bluez was REMOVED from all Termux repos (verified
    2026-12-21) - BT attacks need the experimental `install.sh --full`
    source build, otherwise the module degrades.
  * XOS kills background apps aggressively → wake lock handling is built in
    (`termux-wake-lock`, best effort) and battery-optimization advice is in
    the diagnostic report.
- **Ollama:** already present on the device with model `qwen3.5:0.8b`
  (user statement). Assistant has a fallback prompt if the tag is missing.

## Confirmed user decisions (2026-12-21)

1. Capability handling: **auto-detect** at startup, degrade gracefully.
2. Modules in v1: recon, pixie dust + WPS PIN, jammer/deauth, hijack/MITM,
   bluetooth attacks (all five selected).
3. Dependencies: **full install via `pkg`**, graceful degradation when a
   package is unavailable.
4. Ollama (`qwen3.5:0.8b`): **both** automatic session summary **and**
   interactive assistant.
5. Logging: **one TXT per session** + summary, finalized on graceful exit.
6. CLI in **English**.

## Architecture overview

```
cli.py (menu/wizards/signals)
 ├─ sysinfo.py      capability detection (cached 1h in ~/.redops)
 ├─ session.py      live TXT logging + finalize()
 ├─ runner.py       subprocess registry: streaming, CANCEL event, kill-group
 ├─ attacks/*       recon | wps | jammer | mitm | bluetooth
 ├─ installer.py    streams install.sh (menu 9 / --setup, fast/full tiers)
 ├─ diagnostics.py  --diagnose: shareable capability/diagnostic report
 ├─ report.py       closing report + optional LLM summary
 ├─ assistant.py    Ollama chat copilot (session-aware)
 └─ tools/          bundled_arpspoof.py, bundled_dnsspoof.py, sslstrip.py
```

Key invariants (do not break):
- Every spawned engine goes through `runner.run*` so Ctrl+C can kill it.
- Every attack writes findings via `session.finding(...)` / `session.event(...)`.
- `App.shutdown()` is idempotent and always finalizes the session TXT.
- Monitor-mode interfaces are tracked in `App.mon_interfaces` and restored
  on shutdown.

## Status board

| Module file | Scope | Code status |
|-------------|-------|-------------|
| 01-foundation.md | config, runner, session, sysinfo | implemented — pending device test |
| 02-installer.md | installer.py + install.sh | v0.2 repo-verified — pending device test |
| 03-wifi-attacks.md | recon, wps, jammer, mitm | implemented — pending device test |
| 04-bluetooth.md | bluetooth module | implemented — pending device test |
| 05-ollama.md | assistant, report, ollama_client | implemented — pending device test |
| 06-testing-release.md | on-device test checklist, v0.1.0 | checklist defined — not executed |
| 07-ghosttrack-osint.md | vendored GhostTrack + stdlib OSINT adapter | implemented — pending device test |

**Nothing has been executed on a real device yet.** The next session should
start with T-00 (`python3 redops.py --diagnose` on the Infinix GT 30 Pro,
send the DIAG file back), then `docs/06-testing-release.md`.

## Decision log

| Date | Decision | Reason |
|------|----------|--------|
| 2026-12-21 | Python stdlib-only, no pip | Termux reliability; user chose full-pkg install but tool itself must not need pip |
| 2026-12-21 | Ctrl+C during attack = stop attack + return to menu; Ctrl+C at menu = full graceful shutdown | keeps one-click flow usable; shutdown still guaranteed via menu 0 |
| 2026-12-21 | Bundled ARP spoofer + sslstrip as stdlib fallbacks | dsniff/sslstrip may be unavailable in Termux repo |
| 2026-12-21 | Pixie dust chain: hcxdumptool → hcxpcap*tool → pixiewps, with reaver fallback advice | pixiewps availability varies by repo state |
| 2026-12-21 | LLM summary auto-generated on shutdown only if Ollama reachable (no prompt) | one-click spirit; can't prompt during signal handling |
| 2026-12-21 | Added `--diagnose` mode + wake-lock handling for the Infinix GT 30 Pro target | device adaptation: stock XOS likely unrooted (degraded attacks must be explained, not mysterious); long attacks must survive Doze; DIAG file = shareable triage artifact |
| 2026-12-21 | Assistant offers fallback to an available model when configured tag is missing | user's Ollama tag may differ from `qwen3.5:0.8b` spelling |
| 2026-12-21 | Installer rewritten as tiered installer verified against live apt indexes (packages.termux.dev) | Termux moved root tools to `termux-root` repo and removed aircrack-ng/reaver/bully/hcx*/dsniff/bettercap/mdk3/bluez from all repos — old pkg list guaranteed "not in repo" failures; now tier 1 = repo packages only, tier 2 (`--full`) = source builds, tier 3 = bundled stdlib fallbacks |
| 2026-12-21 | Installer v0.3: login-free source fetching (codeload tarballs first, `GIT_TERMINAL_PROMPT=0` clone fallback), corrected repo owners (`ZerBea` not `ZerBecker`, `kimocoder/bully` not dead `dvidster/bully`) | v0.2 used 404 GitHub URLs → git prompted for a GitHub login on the device; user reported "repo yang harus login" |
| 2026-12-21 | CLI bootstrap hardened: capability scan + session log failures now print traceback and fall back (empty profile / _NullSession) instead of exiting silently | on-device `python3 redops.py` exited with zero output because the last-resort handler printed nothing when the exception happened before the session existed |
| 2026-12-21 | Added `bundled_dnsspoof.py` (stdlib DNS responder) | dsniff is gone upstream; keeps DNS-hijack part of MITM alive (needs root for UDP/53) |
| 2026-12-21 | ANSI colour layer (`redops/ui.py`, install.sh) with auto-disable (non-tty / NO_COLOR / dumb TERM); session log strips ANSI so TXT stays clean | user asked for "lebih berwarna"; colours must never pollute logs |
| 2026-12-21 | One-click automation audit: interface auto-picked, AP auto-selected (strongest WPS), gateway auto-detected, victim auto-picked from kernel ARP/neighbour table, full DNS hijack default (`*` rule), pixie dust auto-falls back to PIN brute force, recon runs every available scan, no manual typing except true last resorts | user: "jangan sampai user mengisi manual - audit semua flow, yang bisa diotomasikan diotomasikan" |
| 2026-12-22 | GhostTrack (HunxByts) vendored as `third_party/GhostTrack` + stdlib adapter `redops/attacks/ghosttrack.py` (menu 10): all 4 features (public IP, IP geo, phone, username sweep) reimplemented on urllib because upstream deps (requests/phonenumbers) are absent from Termux repos; phonenumbers installed best-effort via pip with offline fallback engine | user: "integrate dengan cara clone + pastikan semua feature berfungsi di device non-root" — all features are network/offline, root-free |

## Known risks / open questions

- Repo reality (verified 2026-12-21 against packages.termux.dev):
  iptables/tcpdump/iw/wireless-tools/wpa-supplicant/pixiewps live in the
  `termux-root` repo (installer subscribes via `pkg install root-repo`);
  aircrack-ng/reaver/bully/hcxdumptool/hcxtools/dsniff/bettercap/mdk3/
  bluez are GONE from every repo → source builds (`--full`) or bundled
  fallbacks. Verify on device (task T-06 in 06-testing-release.md).
- hcxdumptool channel handling: we set the channel via `iw dev ... set
  channel` instead of relying on a hcxdumptool flag. Verify on device.
- Android BT stack may refuse `bluetoothctl system-alias` without root.
- Android 16 WiFi driver monitor-mode support varies per device.
- Ollama model tag `qwen3.5:0.8b` is user-specified; if unavailable the
  assistant prints available models and suggests `ollama pull`.
