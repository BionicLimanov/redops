"""Setup orchestrator for RedOps (menu 9 / --setup).

Single source of truth for what gets installed is `install.sh` in the
project root (so the menu and a manual shell produce identical results):

    bash install.sh         # tier 1: repo packages only (~2-5 min)
    bash install.sh --full   # tier 2: + source builds (aircrack-ng, reaver,
                             #         bully, hcxdumptool, hcxtools, bluez)

Context (verified against packages.termux.dev, 2026-12-21):
  * termux-main provides nmap/net-tools/dnsutils/termux-api/build tools.
  * termux-root (subscribed via `pkg install root-repo`) provides
    iptables/tcpdump/iw/wireless-tools/wpa-supplicant/pixiewps.
  * aircrack-ng, reaver, bully, hcxdumptool, hcxtools, dsniff, bettercap,
    mdk3 and bluez were REMOVED from the official repos -> source builds
    (tier 2) or bundled Python fallbacks (tier 3, already in redops/tools/).

This module streams install.sh into the session log and refreshes the
capability cache afterwards so menus reflect reality.
"""

from . import runner
from . import sysinfo
from . import ui
from .config import PROJECT_ROOT

INSTALL_SH = PROJECT_ROOT / "install.sh"


def run_setup(app, full: bool = False):
    session = app.session
    mode = "FULL (repo + source builds)" if full else "FAST (repo packages)"
    session.section(f"SETUP / INSTALL - {mode}")

    if not INSTALL_SH.exists():
        session.event("setup: install.sh not found next to the project root",
                      "ERR")
        print("[!] install.sh missing from the project directory")
        return {"error": "install.sh missing"}

    cmd = ["bash", str(INSTALL_SH)] + (["--full"] if full else [])
    print(f"[*] Running: {' '.join(cmd)}")
    print("    Output is streamed into the session log. This can take a while.\n")
    session.event("setup: " + " ".join(cmd))

    code, cancelled, _ = runner.run_stream(
        cmd,
        timeout=None if full else 900,
        on_line=lambda ln: session.tool_line(ln),
    )

    if cancelled:
        session.event("setup: cancelled by user", "WARN")
    elif code == 0:
        session.event("setup: installer finished", "OK")
    else:
        session.event(f"setup: installer exited with code {code}", "WARN")

    # refresh capability cache so menus/diagnostics reflect the new reality
    app.caps = sysinfo.collect(force=True)
    installed = sysinfo.installed_tools(app.caps)
    session.finding("setup", f"tools available after setup: {len(installed)}")

    print("\n=== Setup summary ===")
    print(f"  tools now available: {ui.green(', '.join(installed)) or ui.dim('none')}")
    missing = sysinfo.missing_tools(app.caps)
    if missing:
        print(f"  still missing      : {ui.red(', '.join(missing))}")
    print("\nNotes:")
    print("  * Source builds (aircrack-ng/reaver/hcx tools) need --full and")
    print("    take 10-40 min on-device. Failures are recorded, never fatal.")
    print("  * bluez is experimental (removed from all Termux repos).")
    print("  * dsniff is gone upstream; RedOps bundles its own ARP/DNS spoofers.")
    print("  * Wi-Fi scanning without root: Termux:API app + termux-api pkg.")
    print(f"  * LLM features: ollama serve + ollama pull "
          f"{app.config.get('ollama', 'model')}")
    print("  * Verify capability on-device: python3 redops.py --diagnose")
    return {"code": code, "cancelled": cancelled}
