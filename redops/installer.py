"""One-shot setup: install attack engines from the Termux package repo.

Runs `pkg update` + `pkg install -y <pkg>` for every engine RedOps can use.
Packages that do not exist in the repo (or fail to build) are recorded as
missing; the platform degrades gracefully at runtime (see sysinfo.TOOLS).
"""

from . import sysinfo
from .runner import run_stream

# (package, purpose) - order = install priority
PKGS = [
    ("nmap", "network discovery & port scan"),
    ("aircrack-ng", "deauth/jammer + capture engines (aireplay-ng, airodump-ng)"),
    ("reaver", "WPS PIN brute force"),
    ("hcxdumptool", "WPS / pixie-dust capture"),
    ("hcxtools", "capture conversion (hcxpcapngtool / hcxpcaptool)"),
    ("bluez", "bluetoothctl / hcitool / l2ping"),
    ("dsniff", "arpspoof / dnsspoof (MITM)"),
    ("iw", "monitor mode control"),
    ("iptables", "port redirect for sslstrip"),
    ("bettercap", "MITM suite (if packaged)"),
    ("mdk3", "wifi flood toolkit (if packaged)"),
    ("bully", "WPS alternative (if packaged)"),
]


def run_setup(app):
    session = app.session
    session.section("SETUP / INSTALL")
    print("\n=== RedOps setup ===")
    print("Installing attack engines from the Termux repo. This can take a while.\n")

    # 1) refresh package lists (best effort, 3 min cap)
    print("[*] pkg update ...")
    code, cancelled, _ = run_stream(
        ["pkg", "update", "-y"], timeout=180,
        on_line=lambda ln: session.tool_line(ln),
    )
    if cancelled:
        session.event("setup: pkg update cancelled", "WARN")
    elif code == 0:
        session.event("setup: package lists refreshed", "OK")
    else:
        session.event(f"setup: pkg update failed (code {code}) - continuing", "WARN")

    # 2) install each package
    results = {}
    for pkg, purpose in PKGS:
        print(f"[*] pkg install -y {pkg}  ({purpose})")
        session.event(f"setup: installing {pkg}")
        code, cancelled, _ = run_stream(
            ["pkg", "install", "-y", pkg], timeout=600,
            on_line=lambda ln: session.tool_line(ln),
        )
        if cancelled:
            results[pkg] = "cancelled"
            break
        results[pkg] = "ok" if code == 0 else "failed"

    # 3) summary + refresh capability cache
    session.section("SETUP RESULT")
    ok_list = [p for p, r in results.items() if r == "ok"]
    bad_list = [p for p, r in results.items() if r != "ok"]
    for pkg in ok_list:
        session.finding("setup", f"installed: {pkg}")
    for pkg in bad_list:
        session.event(f"setup: {pkg} NOT installed ({results[pkg]})", "WARN")

    sysinfo.collect(force=True)
    caps = app.caps = sysinfo.collect(force=True)

    print("\n=== Setup summary ===")
    print(f"  installed : {', '.join(ok_list) or 'none'}")
    if bad_list:
        print(f"  missing   : {', '.join(bad_list)}")
    print("\nNotes:")
    print("  * Pixie dust / deauth / MITM need root or a monitor-mode adapter.")
    print("  * For wifi scanning without root, install the Termux:API app and")
    print("    run: pkg install termux-api")
    print("  * For the LLM features: ollama serve + ollama pull "
          + str(app.config.get('ollama', 'model')))
    session.event("setup: finished", "OK")
    return results
