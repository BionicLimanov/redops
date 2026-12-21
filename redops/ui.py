"""ANSI colour helpers for the RedOps CLI.

Colours make the menu and status output scannable on Termux, but they must
never pollute files: the module auto-disables when

  * stdout is not a tty (piped / redirected),
  * $NO_COLOR is set (https://no-color.org),
  * $TERM is empty or "dumb".

`strip_ansi()` is used by the session logger so streamed engine output that
contains escape codes stays clean in the TXT logs.
"""

import os
import re
import sys

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
BLUE = "\x1b[34m"
MAGENTA = "\x1b[35m"
CYAN = "\x1b[36m"


def _detect() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "") in ("", "dumb"):
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


COLOR = _detect()

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (keeps TXT session logs clean)."""
    return _ANSI_RE.sub("", text)


def paint(text: str, *codes: str) -> str:
    if not COLOR or not codes:
        return text
    return "".join(codes) + text + RESET


def red(t):    return paint(t, RED)
def green(t):  return paint(t, GREEN)
def yellow(t): return paint(t, YELLOW)
def blue(t):   return paint(t, BLUE)
def magenta(t): return paint(t, MAGENTA)
def cyan(t):   return paint(t, CYAN)
def bold(t):   return paint(t, BOLD)
def dim(t):    return paint(t, DIM)


# -- semantic status prefixes (terminal only) ---------------------------------

def ok(msg: str) -> str:
    return paint(f"  [OK]   {msg}", GREEN)


def miss(msg: str) -> str:
    return paint(f"  [MISS] {msg}", RED)


def warn(msg: str) -> str:
    return paint(f"  [!]    {msg}", YELLOW)


def info(msg: str) -> str:
    return paint(f"  [*]    {msg}", CYAN)


def section(title: str) -> str:
    return paint(f"\n=== {title} ===", BOLD, CYAN)
