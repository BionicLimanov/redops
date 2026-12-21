"""Capability detection: root, wireless interfaces, monitor mode feasibility,
installed attack tools, bluetooth stack and Ollama availability.

Results are cached in ~/.redops/device_profile.json (TTL 1h) and can be
forced with force=True (menu option "Re-run capability scan").
"""

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from .config import PROFILE_FILE

CACHE_TTL = 3600

# tool -> purpose (for the summary and the diagnostics report).
# Repo reality (verified 2026-12-21): termux-main has nmap/net-tools/etc.,
# termux-root (pkg install root-repo) has iptables/tcpdump/iw/pixiewps etc.
# aircrack-ng/reaver/bully/hcx*/bluez were REMOVED upstream -> source builds
# via install.sh --full; dsniff is dead -> bundled fallbacks in redops/tools/.
TOOLS = {
    "nmap": "network discovery & port scan (termux-main)",
    "aireplay-ng": "deauth / jammer engine (aircrack-ng source build)",
    "airodump-ng": "wifi capture (aircrack-ng source build)",
    "reaver": "WPS PIN brute force (source build)",
    "bully": "WPS PIN brute force alternative (source build)",
    "hcxdumptool": "WPS / pixie-dust frame capture (source build)",
    "hcxpcapngtool": "capture conversion (hcxtools source build)",
    "hcxpcaptool": "capture -> .ess conversion (pixiewps input)",
    "pixiewps": "offline WPS PIN recovery (termux-root repo)",
    "arpspoof": "ARP spoofing (dsniff; bundled fallback built-in)",
    "dnsspoof": "DNS spoofing (dsniff; bundled fallback built-in)",
    "bluetoothctl": "bluetooth control (bluez; experimental source build)",
    "hcitool": "bluetooth inquiry (bluez; experimental)",
    "l2ping": "bluetooth probe / flood (bluez; experimental)",
    "iw": "wifi interface control (termux-root repo)",
    "iptables": "port redirect (termux-root repo)",
    "tcpdump": "packet capture (termux-root repo)",
    "termux-wifi-scaninfo": "wifi scan via Termux:API app",
}


def _run(cmd, timeout=4):
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            start_new_session=os.name == "posix",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired):
        return 127, "", ""


def has_root() -> bool:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    code, out, _ = _run(["su", "-c", "id -u"], timeout=3)
    return code == 0 and out.strip() == "0"


def wireless_interfaces():
    """Best-effort list of wireless interfaces (no root required)."""
    ifaces = []
    net = Path("/sys/class/net")
    if net.is_dir():
        for entry in sorted(net.iterdir()):
            name = entry.name
            if (entry / "wireless").exists() or (entry / "phy80211").exists():
                ifaces.append(name)
                continue
            if re.match(r"^(wlan|wl|ath|mlan|sw wlan)", name):
                ifaces.append(name)
    if not ifaces:
        # fallback: ask the kernel via /proc/net/wireless
        try:
            with open("/proc/net/wireless", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh.readlines()[1:]:
                    name = line.split(":")[0].strip()
                    if name:
                        ifaces.append(name)
        except OSError:
            pass
    return ifaces


def monitor_capable(root: bool) -> str:
    """Rough assessment: 'yes' (root), 'maybe', 'no'."""
    if shutil.which("iw") is None:
        return "no"
    if root:
        return "yes"
    return "maybe"


def tools_status() -> dict:
    return {name: shutil.which(name) is not None for name in TOOLS}


def bluetooth_state() -> dict:
    state = {"available": shutil.which("bluetoothctl") is not None, "powered": None}
    if not state["available"]:
        return state
    code, out, _ = _run(["bluetoothctl", "show"], timeout=5)
    if code == 0:
        m = re.search(r"Powered:\s*(yes|no)", out)
        if m:
            state["powered"] = m.group(1) == "yes"
    return state


def ollama_status(host: str):
    """Returns (reachable: bool, models: [str])."""
    import urllib.request
    url = host.rstrip("/") + "/api/tags"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        models = [m.get("name", "") for m in data.get("models", [])]
        return True, models
    except Exception:
        return False, []


def android_info() -> dict:
    """Best-effort Android properties via getprop (empty off-device)."""
    props = {}
    if shutil.which("getprop"):
        for key in ("ro.product.model", "ro.build.version.release",
                    "ro.product.manufacturer", "ro.board.platform"):
            code, out, _ = _run(["getprop", key], timeout=3)
            if code == 0 and out.strip():
                props[key] = out.strip()
    return props


def usb_devices() -> list:
    """Enumerate USB devices (idVendor:idProduct). Useful to spot OTG WiFi
    adapters that could enable monitor mode without root."""
    devs = []
    base = Path("/sys/bus/usb/devices")
    if base.is_dir():
        for entry in sorted(base.iterdir()):
            vid_f, pid_f = entry / "idVendor", entry / "idProduct"
            if vid_f.exists() and pid_f.exists():
                try:
                    devs.append({"id": entry.name,
                                 "vid": vid_f.read_text().strip(),
                                 "pid": pid_f.read_text().strip()})
                except OSError:
                    pass
    return devs


def collect(force: bool = False, ollama_host: str = "http://127.0.0.1:11434") -> dict:
    """Build (or reuse cached) capability profile."""
    if not force and PROFILE_FILE.exists():
        try:
            with open(PROFILE_FILE, "r", encoding="utf-8") as fh:
                cached = json.load(fh)
            if time.time() - float(cached.get("_ts", 0)) < CACHE_TTL:
                return cached
        except (OSError, ValueError):
            pass

    root = has_root()
    caps = {
        "_ts": time.time(),
        "platform": os.name,
        "root": root,
        "interfaces": wireless_interfaces(),
        "monitor": monitor_capable(root),
        "tools": tools_status(),
        "bluetooth": bluetooth_state(),
        "android": android_info(),
        "usb": usb_devices(),
    }
    reachable, models = ollama_status(ollama_host)
    caps["ollama"] = {"reachable": reachable, "models": models}
    try:
        PROFILE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(PROFILE_FILE, "w", encoding="utf-8") as fh:
            json.dump(caps, fh, indent=2)
    except OSError:
        pass
    return caps


def installed_tools(caps: dict) -> list:
    return sorted(name for name, ok in caps.get("tools", {}).items() if ok)


def missing_tools(caps: dict) -> list:
    return sorted(name for name, ok in caps.get("tools", {}).items() if not ok)


def summary_line(caps: dict) -> str:
    """One-line capability summary for the session log header."""
    root = "root" if caps.get("root") else "no-root"
    mon = caps.get("monitor", "?")
    ntools = len(installed_tools(caps))
    bt = "bt:yes" if caps.get("bluetooth", {}).get("available") else "bt:no"
    ol = "ollama:yes" if caps.get("ollama", {}).get("reachable") else "ollama:no"
    return f"{root} | monitor:{mon} | tools:{ntools}/{len(TOOLS)} | {bt} | {ol}"


def print_summary(caps: dict):
    from . import ui
    tools = caps.get("tools", {})
    missing = missing_tools(caps)
    print("  Capabilities")
    root = caps.get("root")
    print("    root access      : "
          + (ui.green("YES") if root else ui.dim("no")))
    ifaces = ", ".join(caps.get("interfaces") or []) or ui.dim("none detected")
    print(f"    wireless ifaces  : {ifaces}")
    print(f"    monitor mode     : {caps.get('monitor', '?')}")
    n = len(installed_tools(caps))
    count = ui.green(f"{n}/{len(tools)}") if n * 2 >= len(tools) \
        else ui.yellow(f"{n}/{len(tools)}")
    print(f"    tools installed  : {count}")
    if missing:
        print(f"    missing tools    : {', '.join(missing[:8])}"
              + (" ..." if len(missing) > 8 else ""))
    bt = caps.get("bluetooth", {})
    bt_state = ui.green("available") if bt.get("available") \
        else ui.dim("not available")
    powered = ""
    if bt.get("powered") is not None:
        powered = " (powered: " + (ui.green("yes") if bt.get("powered")
                                   else ui.dim("no")) + ")"
    print(f"    bluetooth        : {bt_state}{powered}")
    ol = caps.get("ollama", {})
    if ol.get("reachable"):
        models = ", ".join(ol.get("models", [])[:3]) or "?"
        print(f"    ollama           : {ui.green('reachable')} (models: {models})")
    else:
        print(f"    ollama           : {ui.dim('not reachable')}")
