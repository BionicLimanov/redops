# RedOps — One-Click Red Team Toolkit for Termux / Android

RedOps is a CLI offensive-security platform built to run on **Termux on
Android** (tested target: Android 16). It gives you a one-click flow for
wireless attacks: scan → pick a target → attack → automatic logging →
graceful shutdown.

```
  ____  _____ _    ___  ____
 |  _ \| ____/ \  / _ \/ ___|
 | |_) |  _/ / \ \| | | \___ \
 |  _ <| |_/ ___ \ |_| | ___) |
 |_| \_\____/_/  \_\___/|____/
```

## Features

| # | Feature | What it does |
|---|---------|--------------|
| 1 | **Recon & scan** | Wi-Fi scan (Termux:API), network discovery + port scan (nmap), Bluetooth inquiry |
| 2 | **WPS attack** | **Pixie dust** (offline PIN recovery via hcxdumptool → pixiewps) and **WPS PIN brute force** (reaver / bully) |
| 3 | **Jammer / deauth** | Deauth flood (aireplay-ng) to kick all or one client off an AP; optional mdk3 beacon flood |
| 4 | **Hijack / MITM** | ARP spoofing (dsniff or bundled raw-socket engine) + SSLStrip HTTPS downgrade + iptables redirect |
| 5 | **Bluetooth attack** | Device fingerprint, name spoof, L2CAP probe, L2CAP flood |
| 6 | **Ollama assistant** | Interactive local LLM copilot (`qwen3.5:0.8b`) with session context |
| 7 | **Session report** | Every run writes one TXT (`logs/SESS_*.txt`); optional LLM-generated executive summary |

**Auto-detect:** on startup RedOps detects root, wireless interfaces,
monitor-mode feasibility, installed tools, Bluetooth stack and Ollama — and
degrades gracefully (with clear warnings in the log) when something is
missing. No hard requirement on root: attacks that need it say so honestly.

**Graceful shutdown:** `Ctrl+C` during an attack stops that attack cleanly
and returns you to the menu. `Ctrl+C` at the menu (or option `0`) triggers
graceful shutdown: kills all engine processes, restores monitor-mode
interfaces, writes the closing report (+ LLM summary if Ollama is reachable)
and finalizes the session TXT. A second `Ctrl+C` forces exit.

## Quick start on Termux

```bash
# 1. clone on the device (Infinix GT 30 Pro etc.)
pkg install -y git
cd ~ && git clone https://github.com/BionicLimanov/redops && cd redops

# 2. one-time setup (installs engines from the Termux repo)
bash install.sh
#    ...or from inside the tool: python3 redops.py --setup  (menu 9)

# 3. (optional) LLM features
pkg install ollama        # if not present
ollama serve &            # keep it running
ollama pull qwen3.5:0.8b

# 4. run
python3 redops.py
```

> Updating later: `cd ~/redops && git pull`

## One-click flow example

```
redops> 2                 # choose "WPS attack"
          1               # choose "Pixie dust"
          (iface auto-selected if only one wireless interface)
          (pick target from cached scan, or type BSSID manually)
          60              # capture seconds (default 60)
          -> hcxdumptool captures, pixiewps recovers the PIN
          -> finding written to logs/SESS_*.txt
redops> 0                 # graceful shutdown, report finalized
```

## Project layout

```
redops.py               entry point (python3 redops.py)
install.sh              Termux installer (pkg-based)
redops/
  cli.py                menu, wizards, graceful shutdown (SIGINT/TERM)
  config.py             config + paths (~/.redops)
  runner.py             subprocess engine: streaming, cancellation, kill-group
  session.py            one-TXT-per-session logger (live + finalized)
  sysinfo.py            capability auto-detection (root/wifi/tools/bt/ollama)
  installer.py          pkg install orchestrator (menu 9 / --setup)
  report.py             closing report + LLM executive summary
  assistant.py          interactive Ollama copilot
  ollama_client.py      stdlib HTTP client for Ollama
  attacks/
    recon.py            wifi / network / bluetooth discovery
    wps.py              pixie dust + WPS PIN brute force, monitor mode mgmt
    jammer.py           deauth flood, beacon flood
    mitm.py             ARP spoof + sslstrip orchestration
    bluetooth.py        fingerprint / spoof / probe / flood
  tools/
    bundled_arpspoof.py raw-socket ARP spoofer (fallback, stdlib only)
    sslstrip.py         minimal SSLStrip proxy (fallback, stdlib only)
logs/                   session TXT files (created at runtime)
docs/                   work orders (see docs/00-MASTER-WORKORDER.md)
```

## Target device notes (Infinix GT 30 Pro / MediaTek Dimensity 8350)

- Stock XOS ships **without root**: pixie dust, deauth jamming and ARP MITM
  need monitor mode / raw sockets, so they degrade honestly unless you root
  (Magisk) or use a USB OTG WiFi adapter whose driver is in-kernel.
- Run `python3 redops.py --diagnose` first — it writes a shareable
  `diagnostics/DIAG_*.txt` describing exactly what works on your unit.
- XOS kills background apps aggressively: RedOps requests `termux-wake-lock`
  automatically when available; also remove Termux from battery optimization
  (and enable *Acquire wakelock* in Termux settings) before long
  deauth/MITM runs.
- Bluetooth attacks work without root via bluez.

## Requirements & degradation matrix

| Capability | Needed for | Without it |
|------------|------------|------------|
| root | monitor mode, injection, deauth, ARP spoof, pixie dust capture | attacks attempted anyway, failures logged clearly |
| aircrack-ng | deauth jammer | jammer disabled with warning |
| hcxdumptool + pixiewps + hcx* | pixie dust | fallback advice: use reaver PIN attack |
| reaver / bully | WPS PIN brute force | module disabled with warning |
| dsniff **or** bundled engine | ARP spoof | bundled raw-socket engine used (still needs root) |
| bluez | bluetooth attacks | module disabled with warning |
| Termux:API app + termux-api pkg | automated wifi scan | manual BSSID entry in wizards |
| Ollama + model | assistant, LLM summaries | deterministic reports only |

## Configuration

Config file: `~/.redops/config.json` (override home with `REDOPS_HOME`).
Defaults: Ollama at `http://127.0.0.1:11434`, model `qwen3.5:0.8b`,
pixie capture 60 s, bluetooth scan 12 s, MITM port 8080.

## Work orders

Development is tracked in `docs/` (multiple MD work orders). Read
`docs/00-MASTER-WORKORDER.md` first — it contains the status board and the
"resume protocol" for continuing in a fresh session.
