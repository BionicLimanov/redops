"""On-device diagnostic report generator.

`python3 redops.py --diagnose` writes diagnostics/DIAG_<ts>.txt containing
device, privilege, wireless, USB/OTG, tool, bluetooth and Ollama status plus
an assessment. Designed to be sent back to the developer for triage — the
bridge between "works on my phone" and reproducible bug reports.
"""

import datetime
import os
import platform
import shutil
import subprocess
from pathlib import Path

from . import __version__
from . import runner
from . import sysinfo
from .config import PROJECT_ROOT

DIAG_DIR = PROJECT_ROOT / "diagnostics"

ANDROID_PROPS = (
    ("ro.product.model", "model"),
    ("ro.product.manufacturer", "manufacturer"),
    ("ro.build.version.release", "android_release"),
    ("ro.build.version.sdk", "android_sdk"),
    ("ro.board.platform", "platform"),
)


def _getprop(key: str):
    if not shutil.which("getprop"):
        return None
    try:
        proc = subprocess.run(["getprop", key], capture_output=True,
                              text=True, timeout=3)
        return proc.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _monitor_test(app, iface: str):
    """Only meaningful with root: flip the iface to monitor mode and back."""
    results = []
    for cmd in (["ip", "link", "set", iface, "down"],
                ["iw", "dev", iface, "set", "type", "monitor"],
                ["ip", "link", "set", iface, "up"]):
        res = runner.run(cmd, timeout=10)
        results.append((" ".join(cmd), res.ok))
    probe = runner.run(["iw", "dev", iface, "info"], timeout=8)
    is_monitor = "monitor" in (probe.out + probe.err).lower()
    # restore managed mode
    for cmd in (["ip", "link", "set", iface, "down"],
                ["iw", "dev", iface, "set", "type", "managed"],
                ["ip", "link", "set", iface, "up"]):
        runner.run(cmd, timeout=10)
    return is_monitor, results


def run(app):
    """Generate the diagnostic file. Returns its path."""
    caps = app.caps
    DIAG_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now()
    path = DIAG_DIR / f"DIAG_{now:%Y-%m-%d_%H-%M-%S}.txt"

    lines = []

    def w(line: str = ""):
        lines.append(line)

    w("=" * 66)
    w("REDOPS DIAGNOSTIC REPORT")
    w("=" * 66)
    w(f"Generated : {now:%Y-%m-%d %H:%M:%S}")
    w(f"RedOps    : v{__version__}")
    w("Purpose   : capability snapshot of this device. Attach this file")
    w("            to the developer chat for triage.")
    w()

    # -- device -------------------------------------------------------------
    w("[Device]")
    for prop, label in ANDROID_PROPS:
        value = _getprop(prop)
        w(f"  {label:<16}: {value or 'n/a'}")
    w(f"  python          : {platform.python_version()}")
    w(f"  machine         : {platform.machine()}")
    w(f"  termux prefix   : {os.environ.get('PREFIX', 'n/a')}")
    w()

    # -- privileges ------------------------------------------------------------
    w("[Privileges]")
    try:
        uid = os.getuid()
    except AttributeError:
        uid = "n/a (non-posix)"
    w(f"  uid             : {uid}")
    w(f"  root            : {'YES' if caps.get('root') else 'no'}")
    w()

    # -- wireless ----------------------------------------------------------------
    w("[Wireless]")
    ifaces = caps.get("interfaces") or []
    w(f"  interfaces      : {', '.join(ifaces) or 'none detected'}")
    w(f"  monitor capable : {caps.get('monitor', '?')}")
    if caps.get("root") and ifaces and shutil.which("iw"):
        w("  running live monitor-mode test ...")
        is_monitor, steps = _monitor_test(app, ifaces[0])
        w(f"  monitor test    : {'PASS' if is_monitor else 'FAIL'} on {ifaces[0]}")
        for cmd, ok in steps:
            w(f"    [{'x' if ok else ' '}] {cmd}")
    elif caps.get("root"):
        w("  monitor test    : skipped (no interface or iw missing)")
    else:
        w("  monitor test    : skipped (requires root)")
    w()

    # -- usb / otg ------------------------------------------------------------------
    w("[USB / OTG]")
    usb = caps.get("usb") or []
    if usb:
        for dev in usb:
            w(f"  {dev['id']:<10} {dev['vid']}:{dev['pid']}")
        w("  note: a USB WiFi adapter here may enable monitor mode without")
        w("        root IF its driver is compiled into the kernel.")
    else:
        w("  no USB devices visible (or not on Android)")
    w()

    # -- tools ----------------------------------------------------------------------
    w("[Tools]")
    tools = caps.get("tools", {})
    for name in sorted(tools):
        w(f"  [{'x' if tools[name] else ' '}] {name:<22} {sysinfo.TOOLS.get(name, '')}")
    w()

    # -- bluetooth ------------------------------------------------------------------
    w("[Bluetooth]")
    bt = caps.get("bluetooth", {})
    w(f"  bluez tools     : {'available' if bt.get('available') else 'missing (removed from Termux repos; try install.sh --full)'}")
    if bt.get("powered") is not None:
        w(f"  adapter powered : {'yes' if bt['powered'] else 'no (enable Bluetooth)'}")
    w()

    # -- ollama ----------------------------------------------------------------------
    w("[Ollama]")
    ol = caps.get("ollama", {})
    w(f"  reachable       : {'yes' if ol.get('reachable') else 'no (ollama serve?)'}")
    models = ol.get("models") or []
    if models:
        w(f"  models          : {', '.join(models)}")
    cfg_model = app.config.get("ollama", "model")
    if ol.get("reachable") and models:
        present = any(m == cfg_model or m.split(":")[0] == cfg_model.split(":")[0]
                      for m in models)
        w(f"  configured model: {cfg_model} -> {'present' if present else 'MISSING'}")
    w()

    # -- wake lock --------------------------------------------------------------------
    w("[Wake lock / battery]")
    if shutil.which("termux-wake-lock"):
        w("  termux-wake-lock: available (RedOps uses it automatically)")
    else:
        w("  termux-wake-lock: not available")
    w("  advice: remove Termux from battery optimization and enable")
    w("          'Acquire wakelock' in Termux settings, otherwise XOS may")
    w("          kill long-running attacks (deauth/MITM) in background.")
    w()

    # -- assessment --------------------------------------------------------------------
    w("[Assessment]")
    verdict = []
    if not caps.get("root"):
        verdict.append(
            "NO ROOT: pixie dust capture, deauth jamming and ARP MITM need "
            "monitor mode / raw sockets and will be degraded. Options: "
            "(a) root via Magisk, (b) USB OTG WiFi adapter whose driver is "
            "in-kernel (check [USB / OTG] + monitor test). Recon and "
            "Bluetooth attacks still work without root.")
    if not ifaces:
        verdict.append("No wireless interface detected - check the device "
                       "WiFi state / Termux permissions.")
    missing = sysinfo.missing_tools(caps)
    if missing:
        verdict.append("Missing tools: " + ", ".join(missing)
                       + " -> run setup (menu 9) first.")
    if not bt.get("available"):
        verdict.append("Bluetooth module disabled - bluez was removed from all "
                       "Termux repos; try 'bash install.sh --full' (experimental "
                       "source build), otherwise bluetooth attacks degrade.")
    if not ol.get("reachable"):
        verdict.append("Ollama not reachable - start it with 'ollama serve'.")
    elif models and not any(m.split(":")[0] == cfg_model.split(":")[0]
                            for m in models):
        verdict.append(f"Configured model '{cfg_model}' missing - "
                       f"ollama pull {cfg_model}")
    if not verdict:
        verdict.append("All checks passed - full offensive capability expected.")
    for i, item in enumerate(verdict, 1):
        w(f"  {i}. {item}")
    w()
    w("=" * 66)
    w("END OF DIAGNOSTIC")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    app.session.event(f"diagnostics: report written to {path}", "OK")
    app.session.finding("diagnostics", f"diagnostic report: {path.name}")

    print(f"\n[+] Diagnostic written to: {path}")
    print("[*] Key points:")
    for item in verdict[:4]:
        print("    - " + item)
    print("\n[*] Send this file back for triage.")
    return path
