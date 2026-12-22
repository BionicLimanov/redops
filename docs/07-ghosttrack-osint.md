# 07 — GhostTrack OSINT module

Status board:

- [x] Vendored clone: `third_party/GhostTrack/` (upstream HunxByts/GhostTrack,
      `GhostTR.py` kept verbatim for provenance / standalone use)
- [x] `redops/attacks/ghosttrack.py` — stdlib-only adapter, all 4 features
- [x] Menu wiring: option `10) OSINT / GhostTrack`
- [x] Non-root verification (all features are network/offline work)
- [ ] Device verification (T-07 below)

## Upstream features → RedOps mapping

| GhostTR.py | RedOps adapter | Data source | Root needed? |
|------------|----------------|-------------|--------------|
| `showIP` | `show_public_ip()` | api.ipify.org | no |
| `IP_Track` | `ip_track()` | ipwho.is | no |
| `phoneGW` | `phone_track()` | `phonenumbers` lib **or** built-in offline fallback | no |
| `TrackLu` | `username_track()` | 24-site probe, 8 parallel workers | no |

## Why an adapter instead of running GhostTR.py directly

Upstream needs `requests` + `phonenumbers`; **neither exists in the Termux
repos** (verified 2026-12-21). The adapter re-implements the same features
with `urllib` (stdlib-only, matching the project invariant) and logs every
result into the session TXT like other attacks. The vendored clone stays for
provenance and can be run standalone after `pip install -r requirements.txt`.

## Phone tracker degradation ladder

1. `phonenumbers` installed (installer best-effort `pip install
   phonenumbers`, tier 1.5) → full metadata: carrier, geocoder, timezones,
   validity, mobile/fixed-line type.
2. Not installed → built-in offline engine: country calling-code table
   (~70 entries incl. +62 ID), region + timezone, formats, heuristic
   validity; carrier reported as "n/a (pip install phonenumbers …)".
3. Unparseable number → honest finding, never a crash.

## Username tracker semantics

- HTTP 200 → FOUND (same as upstream).
- HTTP 403/429/999 → BOT-WALL (upstream would say "not found"; we report it
  honestly as a bot wall instead of a false negative).
- Other → not found.
- Parallel probes (ThreadPoolExecutor, 8 workers, 8 s timeout each) so the
  24-site sweep stays fast on mobile networks.

## Acceptance criteria

- [x] All four features run on a non-root machine (verified on dev box).
- [x] Every result written to session findings (`category=osint`).
- [x] No crash on exotic glyphs (country flag emoji re-encoded for legacy
      consoles; Termux/UTF-8 unaffected).
- [ ] On device (T-07): menu 10 → each option returns data; phone tracker
      shows carrier after `pip install phonenumbers` succeeded in setup.

## Notes for future work

- Seeker-style geolocation combo (upstream README mentions it) — needs a
  visible AP/hotspot; out of scope for v1.
- Rate-limit aware probing (some sites 429 under parallel load) — currently
  classified as BOT-WALL, acceptable.
