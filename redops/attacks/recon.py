"""Recon & scanning: subnet discovery, wifi scan, network/port scan,
bluetooth discovery. Results are cached for target selection by other
attack modules (one-click flow: scan once, pick a target)."""

import json
import re
import shutil
import subprocess
import time

from .. import runner
from ..sysinfo import TOOLS

HOST_RE = re.compile(r"Nmap scan report for (?:\S+ \()?(\d+\.\d+\.\d+\.\d+)")
MAC_RE = re.compile(r"MAC Address: ([0-9A-Fa-f:]{17})")


def default_gateway():
    """Best-effort default gateway + our own IP (no root needed)."""
    try:
        out = subprocess.run(
            ["ip", "route"], capture_output=True, text=True, timeout=4
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    gw = None
    m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
    if m:
        gw = m.group(1)
    my_ip = None
    m = re.search(r"src (\d+\.\d+\.\d+\.\d+)", out)
    if m:
        my_ip = m.group(1)
    return gw, my_ip


def subnet_cidr(gateway_ip: str):
    if not gateway_ip:
        return None
    parts = gateway_ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def wifi_scan(app):
    """Scan nearby wifi APs.

    Tries, in order: Termux:API (termux-wifi-scaninfo) -> airodump-ng
    (needs monitor mode) -> manual. Returns list of AP dicts.
    """
    session = app.session
    session.section("RECON: WIFI SCAN")

    if shutil.which("termux-wifi-scaninfo"):
        session.event("wifi scan: using termux-wifi-scaninfo (Termux:API)")
        res = runner.run(["termux-wifi-scaninfo"], timeout=30)
        if res.ok and res.out.strip():
            try:
                raw = json.loads(res.out)
                aps = []
                for item in raw if isinstance(raw, list) else [raw]:
                    aps.append({
                        "ssid": item.get("ssid", "?"),
                        "bssid": item.get("BSSID", item.get("bssid", "?")),
                        "channel": item.get("channel", item.get("frequency", "?")),
                        "rssi": item.get("level", "?"),
                        "security": item.get("capabilities", "?"),
                        "wps": "WPS" in str(item.get("capabilities", "")),
                        "source": "termux-api",
                    })
                session.kv("wifi_scan_count", len(aps))
                for ap in aps:
                    session.finding(
                        "wifi",
                        f"{ap['ssid']} {ap['bssid']} ch{ap['channel']} {ap['security']}",
                    )
                app.config.save_scan({"wifi": aps, "ts": time.time()})
                return aps
            except (ValueError, KeyError) as exc:
                session.event(f"wifi scan: parse failed ({exc})", "WARN")

    # airodump fallback (needs monitor mode / root)
    if shutil.which("airodump-ng") and app.caps.get("root"):
        from . import wps as wps_mod
        iface = app.pick_interface()
        if iface:
            wps_mod.ensure_monitor(app, iface)
            session.event("wifi scan: airodump-ng (60s)")
            code, cancelled, tail = runner.run_stream(
                ["airodump-ng", "--output-format", "csv",
                 "-a", iface], timeout=60,
                on_line=lambda ln: session.tool_line(ln),
            )
            session.event("airodump scan finished (see raw output above)")

    session.event("wifi scan: no automated source available - "
                  "enter targets manually in attack wizards", "WARN")
    return []


def network_scan(app, subnet=None):
    """Host discovery + optional port scan with nmap."""
    session = app.session
    session.section("RECON: NETWORK SCAN")

    gw, my_ip = default_gateway()
    session.kv("default_gateway", gw or "unknown")
    session.kv("local_ip", my_ip or "unknown")
    if not subnet:
        subnet = subnet_cidr(gw)
    if not subnet:
        session.event("network scan: could not derive subnet - enter manually", "WARN")
        try:
            subnet = input("  subnet [192.168.1.0/24]: ").strip() or "192.168.1.0/24"
        except (EOFError, KeyboardInterrupt):
            return []

    if not shutil.which("nmap"):
        session.event("network scan: nmap not installed - run setup (menu 9)", "WARN")
        return []

    session.event(f"network scan: nmap -sn {subnet}")
    res = runner.run(["nmap", "-sn", subnet], timeout=180)
    hosts = []
    for line in res.text().splitlines():
        m = HOST_RE.search(line)
        if m:
            hosts.append({"ip": m.group(1)})
        m2 = MAC_RE.search(line)
        if m2 and hosts:
            hosts[-1]["mac"] = m2.group(1)
    session.kv("hosts_discovered", len(hosts))
    for h in hosts:
        session.finding("host", f"{h['ip']} {h.get('mac', '')}".strip())

    scan = app.config.load_scan()
    scan["network"] = hosts
    app.config.save_scan(scan)

    # optional deeper scan on one host
    if hosts:
        try:
            pick = input("  port-scan a host? [ip or Enter to skip]: ").strip()
        except (EOFError, KeyboardInterrupt):
            pick = ""
        if pick:
            session.event(f"port scan: nmap -sT -Pn --top-ports 200 {pick}")
            res2 = runner.run(
                ["nmap", "-sT", "-Pn", "--top-ports", "200", pick], timeout=300
            )
            session.tool_line("\n".join(res2.text().splitlines()[-40:]))
            scan.setdefault("portscan", {})[pick] = res2.text()[-4000:]
            app.config.save_scan(scan)
    return hosts


def bluetooth_scan(app, seconds=None):
    """Inquiry scan via bluetoothctl (fallback hcitool). Returns device list."""
    session = app.session
    session.section("RECON: BLUETOOTH SCAN")
    seconds = seconds or int(app.config.get("attack", "bt_scan_seconds", 12))

    if not shutil.which("bluetoothctl"):
        session.event("bluetooth: bluez is no longer in the official Termux "
                      "repos - try 'bash install.sh --full' (experimental "
                      "source build); bluetooth module degraded", "WARN")
        return []

    session.event(f"bluetooth inquiry {seconds}s ...")
    runner.run(["bluetoothctl", "--timeout", str(seconds), "scan", "on"],
               timeout=seconds + 10)
    res = runner.run(["bluetoothctl", "devices"], timeout=15)
    devices = []
    if res.ok:
        for line in res.out.splitlines():
            m = re.match(r"Device\s+([0-9A-F:]{17}):\s+(.*)", line.strip())
            if m:
                devices.append({"mac": m.group(1), "name": m.group(2)})
    else:
        # hcitool fallback
        if shutil.which("hcitool"):
            res = runner.run(["hcitool", "inq"], timeout=seconds + 10)
            for line in res.text().splitlines():
                m = re.match(r"\s*([0-9A-F:]{17})\s+(.*)", line)
                if m:
                    devices.append({"mac": m.group(1), "name": m.group(2)})

    session.kv("bt_devices_found", len(devices))
    for d in devices:
        session.finding("bluetooth", f"{d['name']} ({d['mac']})")

    scan = app.config.load_scan()
    scan["bluetooth"] = devices
    app.config.save_scan(scan)
    return devices
