# 02 — Installer & setup flow

Status board:

- [x] `redops/installer.py` — `pkg update` + per-package install, result log
- [x] `install.sh` — standalone shell installer with verification pass
- [x] Menu wiring: option 9 / `--setup` flag
- [ ] Device verification (T-02)

## Spec

### Package list (install order = priority)

| Package | Purpose | Fallback if missing |
|---------|---------|---------------------|
| nmap | recon | manual IP entry |
| aircrack-ng | deauth/capture | jammer disabled w/ warning |
| reaver | WPS PIN | bully, else module disabled |
| hcxdumptool | pixie capture | pixie disabled, advise reaver |
| hcxtools | conversion | pixie partial (capture only) |
| bluez | bluetooth | bt module disabled |
| dsniff | arpspoof/dnsspoof | **bundled_arpspoof.py** (still needs root) |
| iw | monitor mode | iwconfig attempt, else warn |
| iptables | sslstrip redirect | sslstrip runs without redirect |
| bettercap | MITM alt | skipped |
| mdk3 | beacon flood | skipped |
| bully | WPS alt | skipped |
| termux-api | wifi scan | manual target entry |

### install.sh
- `pkg update -y` (best effort), then `pkg install -y` each package, then a
  verification pass printing `[x]/[ ]` per critical tool, then hints
  (ollama, Termux:API, root).

## Acceptance criteria

- [x] Installer never aborts on a single package failure (per-pkg capture).
- [x] After setup, `sysinfo.collect(force=True)` refreshes the capability
      cache so menus immediately reflect new tools.
- [ ] On device: all repo-available packages install without interactive
      prompts (`-y` everywhere) (verify T-02).

## Notes for future work

- If a package fails to build on Android 16 (e.g. dsniff), consider adding a
  compile-from-source recipe section here (cross-compile notes, `$PREFIX`).
- `mdk3` is historically source-only; if needed, add a build script
  (`tools/build_mdk3.sh`) rather than expanding the pkg list.
