"""Session logger: one TXT file per session.

Everything an attack does is appended here live (chronological, timestamped)
so a crash still leaves a useful artifact, and the file is finalized with a
summary on graceful shutdown (Ctrl+C or menu exit).
"""

import datetime
import re
import threading
from collections import deque

from .config import LOG_DIR

MAX_CONTEXT_EVENTS = 200
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class Session:
    def __init__(self, caps_summary: str = "", tag: str = "MANUAL"):
        self.started = datetime.datetime.now()
        self.tag = tag
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        stamp = self.started.strftime("%Y-%m-%d_%H-%M-%S")
        self.path = LOG_DIR / f"SESS_{stamp}_{tag}.txt"
        self._lock = threading.Lock()
        self._events = deque(maxlen=MAX_CONTEXT_EVENTS)
        self.findings = []          # list of (category, text)
        self.data = {}              # key -> value (structured facts)
        self.current_section = None
        self._f = open(self.path, "w", encoding="utf-8", buffering=1)
        self._write_header(caps_summary)

    # -- low level ----------------------------------------------------------
    def _write(self, line: str):
        with self._lock:
            try:
                self._f.write(line + "\n")
                self._f.flush()
            except OSError:
                pass

    def _write_header(self, caps_summary: str):
        self._write("=" * 66)
        self._write("REDOPS SESSION LOG")
        self._write("=" * 66)
        self._write(f"Started   : {self.started:%Y-%m-%d %H:%M:%S}")
        self._write(f"Tag       : {self.tag}")
        if caps_summary:
            self._write("Device    : " + caps_summary)
        self._write("")

    # -- public API -----------------------------------------------------------
    def event(self, msg: str, level: str = "INFO"):
        stamp = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{stamp}] {level:<5} {msg}"
        self._write(line)
        self._events.append(line)

    def tool_line(self, line: str):
        """Raw engine output, truncated, no timestamp spam.

        ANSI colour codes are stripped so streamed engine/installer output
        stays clean in the TXT session log.
        """
        line = _ANSI_RE.sub("", line)
        if len(line) > 300:
            line = line[:297] + "..."
        self._write("    | " + line)

    def section(self, title: str):
        self.current_section = title
        self._write("")
        self._write("-" * 66)
        self._write(f"SECTION: {title}")
        self._write("-" * 66)
        self._events.append(f"[SECTION] {title}")

    def finding(self, category: str, text: str):
        self.findings.append((category, text))
        self._write(f"[FINDING] ({category}) {text}")
        self._events.append(f"[FINDING] ({category}) {text}")

    def kv(self, key: str, value):
        self.data[key] = value
        self._write(f"[DATA] {key} = {value}")

    def blank(self):
        self._write("")

    # -- context for the local LLM -------------------------------------------
    def context_text(self, limit: int = 120) -> str:
        events = list(self._events)[-limit:]
        findings = "\n".join(f"- {c}: {t}" for c, t in self.findings[-40:])
        data = "\n".join(f"- {k} = {v}" for k, v in list(self.data.items())[-40:])
        parts = []
        if events:
            parts.append("EVENTS:\n" + "\n".join(events))
        if findings:
            parts.append("FINDINGS:\n" + findings)
        if data:
            parts.append("DATA:\n" + data)
        return "\n\n".join(parts)

    def finalize(self, footer: str = ""):
        self._write("")
        self._write("=" * 66)
        self._write("SESSION SUMMARY")
        self._write("=" * 66)
        ended = datetime.datetime.now()
        self._write(f"Ended     : {ended:%Y-%m-%d %H:%M:%S}")
        self._write(f"Duration  : {ended - self.started}")
        self._write(f"Findings  : {len(self.findings)}")
        for cat, text in self.findings:
            self._write(f"  * [{cat}] {text}")
        if footer:
            self._write("")
            self._write(footer)
        self._write("=" * 66)
        self._write("END OF SESSION")
        try:
            self._f.close()
        except OSError:
            pass
