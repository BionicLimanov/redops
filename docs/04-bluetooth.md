# 04 — Bluetooth attack module

Status board:

- [x] `attacks/bluetooth.py` — scan / fingerprint / name spoof / probe / flood
- [x] wired into menu option 5 (scan-then-action loop)
- [ ] Device verification (T-06)

## Spec

Requires `bluez` (`bluetoothctl`, `hcitool`, `l2ping`). **Reality check
2026-12-21:** bluez was removed from ALL Termux repos, so the binaries
only exist after `bash install.sh --full` (experimental meson source
build). Without them the module degrades with a clear message — never
promises BT attacks silently.

| Action | Command | Notes |
|--------|---------|-------|
| scan | `bluetoothctl --timeout N scan on` + `bluetoothctl devices` | fallback `hcitool inq`; results cached |
| fingerprint | `bluetoothctl info <mac>` | output logged + `kv` |
| name spoof | `bluetoothctl system-alias <name>` (fallback `system-name`) | Android stack may refuse w/o root → honest warning |
| probe | `l2ping -c 5 <mac>` | reachability check |
| flood | `l2ping -f <mac>` | runs until cancelled (DoS / wake attack) |

## Acceptance criteria

- [x] Scan results cached and offered to the action loop.
- [x] All actions write findings (`category=bluetooth`).
- [ ] On device: scan finds at least one nearby device (T-06).
- [ ] On device: probe/flood behave as documented (BlueZ version dependent).

## Known follow-ups

- BlueBorne / BIAS style probes need custom L2CAP payloads — v0.2 candidate.
- Pair-jacking / spoofed-connection attacks: needs a fake central — v0.2.
- On some Android builds `bluetoothctl` needs the BT service enabled in
  system settings; document in troubleshooting if T-06 fails.
