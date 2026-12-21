# 06 — Testing on device & v0.1.0 release

Status board:

- [ ] T-00 … T-08 executed on a real Termux/Android device (Infinix GT 30 Pro)
- [ ] v0.1.0 tag

## Pre-flight (on the device)

```bash
# inside Termux on the Infinix GT 30 Pro:
pkg install -y git
cd ~ && git clone https://github.com/BionicLimanov/redops && cd redops
bash install.sh
```

### T-00 Device diagnostics (do this FIRST on the Infinix GT 30 Pro)
- [ ] `python3 redops.py --diagnose` completes and writes `diagnostics/DIAG_*.txt`
- [ ] DIAG file sent back for triage (this replaces guessing about the device)
- Device expectations (Infinix GT 30 Pro / Dimensity 8350, stock XOS):
  * probably **no root** → expect degraded pixie dust / deauth / MITM,
    explained in the report's [Assessment]
  * if rooted (Magisk): re-run diagnose; the live monitor-mode test should
    PASS on the internal interface
  * Bluetooth should show as available; Ollama reachable (user has it)
- Result: ______

## Test checklist

### T-01 Capability detection
- [ ] `python3 redops.py` starts, prints capability summary without crashing
- [ ] Summary matches reality (root? tools? bluetooth? ollama?)
- [ ] Option 8 (re-scan) refreshes the cache
- Result: ______

### T-02 Installer
- [ ] `--setup` installs repo-available packages; failures recorded, no abort
- [ ] After setup, capability summary shows newly installed tools
- Result: ______

### T-03 WPS / pixie dust (needs: root or monitor adapter + WPS-enabled AP)
- [ ] Monitor mode enabled & verified (`iw dev <i> info` shows monitor)
- [ ] hcxdumptool capture produced a non-empty pcapng
- [ ] Conversion + pixiewps ran; PIN (if any) appears in findings & TXT log
- [ ] If pixiewps unavailable: reaver fallback advice shown
- Result: ______

### T-04 Jammer / deauth
- [ ] `aireplay-ng` flood starts and streams output into the log
- [ ] A victim device actually gets disconnected (verify on a phone)
- [ ] Ctrl+C stops the flood within ~2 s; session log records the stop
- Result: ______

### T-05 MITM / hijack
- [ ] Engine chosen (dsniff or bundled); non-root → degraded finding
- [ ] With root: victim traffic flows through attacker; sslstrip listener up
- [ ] iptables redirect added and removed on stop
- Result: ______

### T-06 Bluetooth
- [ ] Scan finds devices (or honest "none found")
- [ ] fingerprint / probe / flood behave as documented
- Result: ______

### T-07 Ollama
- [ ] Assistant answers with session context (`/status` shows snapshot)
- [ ] Shutdown LLM summary generated when ollama reachable; skipped cleanly
      when not
- Result: ______

### T-08 Graceful shutdown & logging
- [ ] Ctrl+C at menu → processes killed, interfaces restored, session TXT
      finalized with summary + findings, "Bye." printed
- [ ] Second Ctrl+C during shutdown force-exits
- [ ] `logs/SESS_*.txt` readable, chronological, findings present
- Result: ______

## Release criteria for v0.1.0

- T-00 … T-08 executed; failures triaged into the matching module work
  order (01-05) as follow-ups, not silently dropped.
- README quick-start verified end-to-end on the target device.

## Bug log

| Date | Task | Symptom | Fix |
|------|------|---------|-----|
| 2026-12-21 | T-03 (smoke) | `'dict' object is not callable` saat wizard pixie dust | `Session.kv` instance attribute shadowed the `kv()` method; attribute renamed to `Session.data` (session.py) |
