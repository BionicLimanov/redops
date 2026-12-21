#!/usr/bin/env bash
# ============================================================================
# RedOps installer for Termux (Android)
#   Usage:  bash install.sh
# What it does:
#   1. refreshes the package lists
#   2. installs every attack engine available in the Termux repo
#   3. verifies what got installed and prints a summary
# Packages that are not available are fine: RedOps degrades gracefully.
# ============================================================================
set -u

echo "=== RedOps installer (Termux) ==="

if ! command -v pkg >/dev/null 2>&1; then
  echo "[!] This does not look like Termux (pkg not found)."
  echo "    RedOps is designed to run on Termux on Android."
  exit 1
fi

echo "[*] Refreshing package lists ..."
pkg update -y || echo "[!] pkg update failed (continuing)"

# package -> purpose
PKGS="
nmap|network discovery & port scan
aircrack-ng|deauth/jammer + capture engines
reaver|WPS PIN brute force
hcxdumptool|WPS / pixie-dust capture
hcxtools|capture conversion tools
bluez|bluetoothctl / hcitool / l2ping
dsniff|arpspoof / dnsspoof (MITM)
iw|monitor mode control
iptables|port redirect for sslstrip
bettercap|MITM suite (if packaged)
mdk3|wifi flood toolkit (if packaged)
bully|WPS alternative (if packaged)
termux-api|wifi scan info (needs Termux:API app too)
"

OK_LIST=""
FAIL_LIST=""

echo "$PKGS" | while IFS='|' read -r pkg purpose; do
  [ -z "$pkg" ] && continue
  echo "[*] Installing $pkg ($purpose) ..."
  if pkg install -y "$pkg" >/dev/null 2>&1; then
    echo "    -> OK"
  else
    echo "    -> FAILED / not in repo (RedOps will degrade gracefully)"
  fi
done

echo
echo "=== Verification ==="
for tool in nmap aireplay-ng reaver hcxdumptool hcxpcapngtool bluetoothctl arpspoof iw; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "  [x] $tool"
  else
    echo "  [ ] $tool  (missing)"
  fi
done

echo
echo "=== Done ==="
echo "Start RedOps with:  python3 redops.py"
echo
echo "Optional extras:"
echo "  * LLM features : ollama serve  +  ollama pull qwen3.5:0.8b"
echo "  * wifi scan    : install the Termux:API app from F-Droid"
echo "  * full power   : root the device (monitor mode + injection)"
