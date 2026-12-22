"""RedOps CLI: main menu, one-click attack wizards, graceful shutdown.

Behaviour notes:
  * Ctrl+C during an attack  -> stop that attack cleanly, keep the session,
    return to the menu (so you can launch the next one-click attack).
  * Ctrl+C at the menu       -> graceful shutdown: kill processes, restore
    interfaces, write the closing report (+ LLM summary if Ollama is up),
    finalize the session TXT and exit.
  * A second Ctrl+C during shutdown forces exit.
"""

import os
import re
import shutil
import signal
import sys
import traceback

from . import __version__
from . import assistant as assistant_mod
from . import diagnostics
from . import installer
from . import report as report_mod
from . import runner
from . import sysinfo
from . import ui
from .attacks import bluetooth, jammer, mitm, recon, wps
from .attacks import ghosttrack
from .config import Config
from .runner import CANCEL, active_count, kill_active_processes
from .session import Session

BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

BANNER = r"""
  ____  _____ _    ___  ____
 |  _ \| ____/ \  / _ \/ ___|
 | |_) |  _/ / \ \| | | \___ \
 |  _ <| |_/ ___ \ |_| | ___) |
 |_| \_\____/_/  \_\___/|____/
"""


# ---------------------------------------------------------------------------
# small input helpers (all prompts have safe defaults -> one-click friendly)
# ---------------------------------------------------------------------------

def _ask(prompt: str, default=None, validator=None):
    while True:
        try:
            raw = input(prompt).strip()
        except EOFError:
            raw = ""
        if not raw:
            if default is not None:
                return default
            print("  (value required)")
            continue
        if validator and not validator(raw):
            print("  invalid value, try again")
            continue
        return raw


def _ask_int(prompt: str, default=None, lo=None, hi=None):
    while True:
        raw = _ask(prompt, default=None if default is None else str(default))
        try:
            value = int(raw)
        except (TypeError, ValueError):
            print("  enter a number")
            continue
        if lo is not None and value < lo:
            print(f"  minimum {lo}")
            continue
        if hi is not None and value > hi:
            print(f"  maximum {hi}")
            continue
        return value


def _ask_yn(prompt: str, default: bool = False) -> bool:
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        try:
            raw = input(prompt + suffix).strip().lower()
        except EOFError:
            raw = ""
        if not raw:
            return default
        if raw in ("y", "yes"):
            return True
        if raw in ("n", "no"):
            return False
        print("  enter y or n")


def _is_ip(value: str) -> bool:
    return bool(IP_RE.match(value))


def _norm_channel(val):
    """Normalise a scan 'channel' field to a 1-14 integer when possible.

    termux-wifi-scaninfo may report a frequency in MHz (2412, 5180, ...).
    2.4 GHz MHz values map cleanly; anything else returns None (caller
    falls back to the last-resort prompt).
    """
    try:
        v = int(float(val))
    except (TypeError, ValueError):
        return None
    if 1 <= v <= 14:
        return v
    if 2400 <= v < 2500:
        ch = round((v - 2407) / 5)
        if 1 <= ch <= 14:
            return ch
    return None


# ---------------------------------------------------------------------------
# fallback session: if the real session log cannot be created (disk/permission
# problem), the CLI must still run and, above all, NEVER exit silently.
# ---------------------------------------------------------------------------

class _NullSession:
    """No-op session used when the real session log is unavailable."""

    path = "(session log unavailable)"
    current_section = None

    def event(self, msg, level="INFO"):
        pass

    def tool_line(self, line):
        pass

    def section(self, title):
        self.current_section = title

    def finding(self, category, text):
        pass

    def kv(self, key, value):
        pass

    def blank(self):
        pass

    def context_text(self, limit=120):
        return ""

    def finalize(self, footer=""):
        pass


# ---------------------------------------------------------------------------
# application
# ---------------------------------------------------------------------------

class App:
    def __init__(self):
        self.config = Config()
        self.caps = {}
        self.session = None
        self.mon_interfaces = []      # interfaces we put into monitor mode
        self.in_operation = False
        self._shutting_down = False
        self._llm_ok = False

    # -- bootstrap ----------------------------------------------------------
    def bootstrap(self):
        host = self.config.get("ollama", "host")
        try:
            self.caps = sysinfo.collect(ollama_host=host)
        except Exception as exc:
            # never die silently: show the error, continue with an empty
            # profile so the menu still works and the user sees what broke
            print(f"[!] capability scan failed: {exc}")
            traceback.print_exc()
            self.caps = {
                "root": False, "interfaces": [], "monitor": "no",
                "tools": {}, "bluetooth": {"available": False, "powered": None},
                "android": {}, "usb": [],
                "ollama": {"reachable": False, "models": []},
            }
        self._llm_ok = bool(self.caps.get("ollama", {}).get("reachable")) \
            and bool(self.config.get("ollama", "enabled"))
        try:
            self.session = Session(
                caps_summary=sysinfo.summary_line(self.caps), tag="OP")
        except Exception as exc:
            print(f"[!] session log unavailable: {exc}")
            traceback.print_exc()
            self.session = _NullSession()
        self.session.event(
            f"redops {__version__} started (pid {os.getpid()})", "OK")
        signal.signal(signal.SIGINT, self._sigint)
        signal.signal(signal.SIGTERM, self._sigterm)
        self._wake_lock(True)

    def _wake_lock(self, enable: bool):
        """Best-effort Android wake lock so long attacks survive Doze/XOS."""
        cmd = "termux-wake-lock" if enable else "termux-wake-unlock"
        if shutil.which(cmd):
            try:
                res = runner.run([cmd], timeout=10)
                self.session.event(
                    f"wake lock {'acquired' if enable else 'released'} "
                    f"({'ok' if res.ok else 'failed'})",
                    "OK" if res.ok else "WARN")
            except Exception:
                pass
        elif enable:
            self.session.event(
                "wake lock: termux-wake-lock not available - disable battery "
                "optimization for Termux (or enable 'Acquire wakelock' in "
                "Termux settings) before long attacks", "WARN")

    def _sigint(self, signum, frame):
        CANCEL.set()
        if self._shutting_down:
            os._exit(130)
        if self.in_operation and active_count() > 0:
            # terminate the running attack engine(s); runner loop unwinds
            kill_active_processes(0.3)
            return
        # at a prompt / menu: behave like a normal Ctrl+C
        raise KeyboardInterrupt

    def _sigterm(self, signum, frame):
        CANCEL.set()
        self.shutdown("sigterm")
        os._exit(0)

    # -- graceful shutdown ----------------------------------------------------
    def shutdown(self, reason: str = "user exit"):
        if self.session is None or self._shutting_down:
            return
        self._shutting_down = True
        print("\n[*] Graceful shutdown ...")
        kill_active_processes()
        for iface in list(self.mon_interfaces):
            try:
                wps.restore_monitor(self, iface)
            except Exception:
                pass
        try:
            self._wake_lock(False)
        except Exception:
            pass
        try:
            report_mod.write_closing_report(self, use_llm=self._llm_ok)
        except Exception as exc:
            self.session.event(f"report error: {exc}", "WARN")
        self.session.finalize(footer=f"Shutdown reason: {reason}")
        print(f"[+] Session log : {self.session.path}")
        if self._llm_ok:
            print("[+] LLM summary : included in the report")
        print("[+] Session finalized. Bye.")

    # -- helpers --------------------------------------------------------------
    def _op(self, fn, *args, **kwargs):
        """Run a menu operation with cancellation bookkeeping."""
        self.in_operation = True
        CANCEL.clear()
        try:
            return fn(*args, **kwargs)
        finally:
            self.in_operation = False

    def pick_interface(self):
        """Auto-select a wireless interface; only ask when none detected."""
        ifaces = self.caps.get("interfaces") or []
        if not ifaces:
            print(ui.warn("  no wireless interface detected "
                          "(root required for monitor mode)"))
            return _ask("  interface name [wlan0]: ", default="wlan0")
        # fully automatic: prefer a classic wifi name, else the first entry
        chosen = next((n for n in ifaces
                       if re.match(r"^(wlan|wl|ath|mlan)", n)), ifaces[0])
        self.session.event(f"iface: auto-selected {chosen}")
        return chosen

    @staticmethod
    def _best_ap(candidates):
        """Auto-pick: WPS-capable first, then strongest signal (no input)."""
        def key(a):
            wps_flag = 1 if a.get("wps") else 0
            try:
                rssi = int(float(a.get("rssi", -100)))
            except (TypeError, ValueError):
                rssi = -100
            return (wps_flag, rssi)
        return max(candidates, key=key)

    def pick_target_ap(self, need_wps: bool = True):
        """One-click AP target: cached scan -> auto scan -> best candidate.

        The user never types a BSSID unless every automated source fails.
        """
        aps = self.config.load_scan().get("wifi", [])
        candidates = [a for a in aps if (a.get("wps") or not need_wps)]
        if not candidates:
            print(ui.info("  no cached AP - auto scanning ..."))
            aps = recon.wifi_scan(self)
            candidates = [a for a in aps if (a.get("wps") or not need_wps)]
        if candidates:
            ap = self._best_ap(candidates)
            bssid = ap.get("bssid")
            if bssid and bssid != "?":
                channel = _norm_channel(ap.get("channel"))
                self.session.event(
                    f"target: auto-selected {ap.get('ssid', '?')} {bssid} "
                    f"ch{channel or '?'}")
                if channel:
                    return bssid, channel
                # 5 GHz / unknown channel: last-resort numeric prompt only
                channel = _ask_int("  channel [1]: ", default=1, lo=1, hi=14)
                return bssid, channel
        # true last resort
        print(ui.warn("  no usable AP found - enter details manually"))
        bssid = _ask("  target BSSID (AA:BB:CC:DD:EE:FF): ",
                     validator=lambda v: bool(BSSID_RE.match(v)))
        channel = _ask_int("  channel [1]: ", default=1, lo=1, hi=14)
        return bssid, channel

    # -- wizards (one-click: everything that can be automated IS automated) --
    def wizard_recon(self):
        """Run every scan this device can run - no mode question."""
        recon.wifi_scan(self)
        recon.network_scan(self)
        bluetooth.scan(self)

    def wizard_wps(self):
        """One-click WPS: pixie dust first, auto fallback to PIN brute force."""
        iface = self.pick_interface()
        bssid, channel = self.pick_target_ap(need_wps=True)
        if not bssid:
            return
        seconds = int(self.config.get("attack", "pixie_capture_seconds", 60))
        pin = wps.pixie_dust(self, bssid, channel, iface, seconds)
        if pin:
            return
        # automatic fallback chain: online PIN brute force, no questions
        if shutil.which("reaver") or shutil.which("bully"):
            minutes = int(self.config.get("attack", "wps_pin_minutes", 5))
            self.session.event(
                f"pixie dust did not recover the PIN - auto falling back to "
                f"online brute force ({minutes} min budget)")
            wps.wps_pin(self, bssid, channel, iface,
                        engine="auto", timeout=minutes * 60)
        else:
            self.session.event("wps: pixie failed and no brute force engine "
                               "installed (try 'bash install.sh --full')",
                               "WARN")

    def wizard_jam(self):
        """One-click jammer: beacon flood if possible, then deauth all."""
        iface = self.pick_interface()
        bssid, _channel = self.pick_target_ap(need_wps=False)
        if not bssid:
            return
        jammer.beacon_flood(self, iface)   # auto-skips when mdk3 is absent
        jammer.deauth(self, bssid, iface, client=None, duration=0)

    def wizard_mitm(self):
        """One-click MITM: auto gateway, auto victim, full DNS hijack."""
        gw, my_ip = recon.default_gateway()
        iface = self.pick_interface()
        gateway = gw or "192.168.1.1"
        self.session.event(f"mitm: gateway auto-detected: {gateway}")

        # victim: first live host from the kernel neighbour table (no typing)
        hosts = recon.live_hosts(exclude={gw, my_ip})
        target = None
        if hosts:
            print("  live hosts (auto-picking the first):")
            for i, h in enumerate(hosts[:5], 1):
                print(f"    {i}) {h['ip']} {h.get('mac', '')}")
            target = hosts[0]["ip"]
        if not target:
            target = _ask("  victim IP (last resort): ", validator=_is_ip)
        self.session.event(f"mitm: victim auto-selected: {target}")

        sslstrip = bool(self.caps.get("root"))
        dns_rules = {"*": my_ip} if my_ip else None
        mitm.run_mitm(self, target, gateway, iface, sslstrip=sslstrip,
                      duration=0, dns_rules=dns_rules)

    def wizard_bluetooth(self):
        devices = bluetooth.scan(self)
        if not devices:
            return
        print("  discovered devices:")
        for i, dev in enumerate(devices, 1):
            print(f"    {i}) {dev['name']} ({dev['mac']})")
        idx = _ask_int("  choose device [1]: ", default=1,
                       lo=1, hi=len(devices))
        mac = devices[idx - 1]["mac"]
        while True:
            print(f"\n  actions on {mac}:")
            print("    1) fingerprint   2) spoof local name")
            print("    3) L2CAP probe   4) L2CAP flood")
            print("    0) back")
            choice = _ask("  choose [0]: ", default="0")
            if choice == "0":
                return
            if choice == "1":
                bluetooth.device_info(self, mac)
            elif choice == "2":
                name = _ask("  new adapter name [REDOPS]: ", default="REDOPS")
                bluetooth.spoof_name(self, name)
            elif choice == "3":
                bluetooth.probe(self, mac)
            elif choice == "4":
                bluetooth.flood(self, mac)
            else:
                print("  unknown option")

    def wizard_report(self):
        print("\n=== Current session ===")
        print(f"  file     : {self.session.path}")
        print(f"  findings : {len(self.session.findings)}")
        for cat, text in self.session.findings:
            print(f"    [{cat}] {text}")
        print("\n  1) generate LLM executive summary now")
        print("  0) back")
        choice = _ask("  choose [0]: ", default="0")
        if choice == "1":
            if not self._llm_ok:
                print("  [!] ollama not reachable / disabled in config")
                return
            print("  generating ...")
            self.session.section("LLM EXECUTIVE SUMMARY (manual)")
            summary = report_mod.llm_summary(self)
            if summary:
                for line in summary.splitlines():
                    self.session._write("  " + line)
                self.session.event("report: LLM summary generated", "OK")
                print(summary)
            else:
                self.session.event("report: LLM summary failed", "WARN")
                print("  [!] generation failed - is the model loaded?")

    def wizard_setup(self):
        full = _ask_yn(
            "  full setup incl. source builds (aircrack-ng, reaver, hcx "
            "tools, experimental bluez)? (~10-40 min) ", False)
        installer.run_setup(self, full=full)

    def wizard_osint(self):
        """GhostTrack OSINT: ip / phone / username reconnaissance.

        OSINT targets live outside the device, so they cannot be derived
        from it - but anything the session already knows (a victim IP from
        MITM, a detected gateway) is offered as the default instead of
        making the user type from scratch.
        """
        print(ui.section("GHOSTTRACK OSINT"))
        print("  1) show my public IP    2) IP tracker")
        print("  3) phone number tracker 4) username tracker")
        print("  0) back")
        choice = _ask("  choose [0]: ", default="0")
        if choice == "1":
            ghosttrack.show_public_ip(self)
        elif choice == "2":
            gw, _my = recon.default_gateway()
            known = self.session.data.get("mitm_target") or gw or ""
            ip = _ask(f"  target IP [{known or '8.8.8.8'}]: ",
                      default=known or "8.8.8.8", validator=_is_ip)
            ghosttrack.ip_track(self, ip)
        elif choice == "3":
            num = _ask("  phone number (e.g. +628123456789): ", default="")
            if num:
                ghosttrack.phone_track(self, num)
        elif choice == "4":
            user = _ask("  username to probe: ", default="")
            if user:
                ghosttrack.username_track(self, user)

    def rescan_capabilities(self):
        self.caps = sysinfo.collect(force=True,
                                    ollama_host=self.config.get("ollama", "host"))
        self._llm_ok = bool(self.caps.get("ollama", {}).get("reachable")) \
            and bool(self.config.get("ollama", "enabled"))
        self.session.event("capabilities rescanned", "OK")
        sysinfo.print_summary(self.caps)

    # -- menu -------------------------------------------------------------------
    def _print_menu(self):
        print(ui.paint(BANNER, ui.CYAN, ui.BOLD))
        print(ui.bold(
            f"  REDOPS v{__version__} - one-click red team toolkit (Termux)"))
        print(ui.dim("=" * 62))
        print("  " + ui.yellow(sysinfo.summary_line(self.caps)))
        if self.session:
            print(ui.dim(f"  session: {self.session.path}"))
        print(ui.dim("=" * 62))
        opts = [
            ("1", "Recon & scan", "wifi / network / bluetooth", "cyan"),
            ("2", "WPS attack", "pixie dust / PIN brute force", "red"),
            ("3", "Jammer / deauth", "kick clients off a target AP", "red"),
            ("4", "Hijack / MITM", "ARP spoof + sslstrip + DNS hijack", "red"),
            ("5", "Bluetooth attack", "fingerprint / spoof / probe / flood", "red"),
            ("6", "Ollama assistant", "local LLM copilot", "magenta"),
            ("7", "Session report", "view + LLM summary", "blue"),
            ("8", "Re-run capability scan", "", "blue"),
            ("9", "Setup / install tools", "", "green"),
            ("10", "OSINT / GhostTrack", "ip / phone / username tracking", "magenta"),
            ("0", "Exit", "graceful shutdown", "yellow"),
        ]
        for num, title, desc, color in opts:
            line = f"  {ui.paint(num, getattr(ui, color))}) " \
                   f"{ui.bold(title)}"
            if desc:
                line += ui.dim(f"  {desc}")
            print(line)
        print(ui.dim("=" * 62))

    def menu(self):
        handlers = {
            "1": self.wizard_recon,
            "2": self.wizard_wps,
            "3": self.wizard_jam,
            "4": self.wizard_mitm,
            "5": self.wizard_bluetooth,
            "6": lambda: assistant_mod.run_assistant(self),
            "7": self.wizard_report,
            "8": self.rescan_capabilities,
            "9": self.wizard_setup,
            "10": self.wizard_osint,
        }
        while True:
            self._print_menu()
            try:
                choice = input("redops> ").strip()
            except EOFError:
                choice = "0"
            except KeyboardInterrupt:
                break
            if not choice:
                continue
            if choice == "0":
                break
            fn = handlers.get(choice)
            if fn is None:
                print("  unknown option")
                continue
            try:
                self._op(fn)
            except KeyboardInterrupt:
                print("\n  (interrupted at menu)")
                break
        self.shutdown("user exit")

    # -- entry -------------------------------------------------------------------
    def start(self, argv):
        self.bootstrap()
        sysinfo.print_summary(self.caps)
        if "--diagnose" in argv:
            self._op(diagnostics.run, self)
            self.shutdown("diagnostics complete")
            return 0
        if "--setup" in argv:
            self._op(self.wizard_setup)
            self.shutdown("setup complete")
            return 0
        if "--assistant" in argv:
            self._op(assistant_mod.run_assistant, self)
            self.shutdown("assistant session")
            return 0
        if "--rescan" in argv:
            self.rescan_capabilities()
        self.menu()
        return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv or "-v" in argv:
        print(f"redops {__version__}")
        return 0
    app = App()
    try:
        return app.start(argv)
    except KeyboardInterrupt:
        app.shutdown("interrupt")
        return 0
    except Exception as exc:  # last-resort: never lose the session log
        # ALWAYS print to the terminal - a silent exit hides the real bug
        print(f"[!] RedOps fatal error: {exc}", file=sys.stderr)
        traceback.print_exc()
        try:
            app.session.event(f"fatal error: {exc}", "ERR")
        except Exception:
            pass
        app.shutdown(f"fatal: {exc}")
        return 1
