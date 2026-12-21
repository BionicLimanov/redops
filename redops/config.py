"""Configuration and on-disk paths for RedOps.

State lives in ~/.redops (override with REDOPS_HOME env var).
Session logs live in <project>/logs.
"""

import json
import os
from pathlib import Path

APP_DIR_NAME = "redops"


def _home() -> Path:
    return Path(os.environ.get("REDOPS_HOME", str(Path.home())))


CONFIG_DIR = _home() / ".redops"
PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = PROJECT_ROOT / "logs"
TMP_DIR = CONFIG_DIR / "tmp"
CONFIG_FILE = CONFIG_DIR / "config.json"
PROFILE_FILE = CONFIG_DIR / "device_profile.json"
SCAN_CACHE = CONFIG_DIR / "last_scan.json"

DEFAULTS = {
    "ollama": {
        "enabled": True,
        "host": "http://127.0.0.1:11434",
        "model": "qwen3.5:0.8b",
    },
    "attack": {
        "pixie_capture_seconds": 60,
        "deauth_seconds": 0,        # 0 = run until cancelled
        "bt_scan_seconds": 12,
        "reaver_delay": 1,
        "wps_pin_minutes": 5,       # auto-fallback PIN brute force budget
        "mitm_port": 8080,
    },
    "logging": {
        "stream_tool_output": True,
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


class Config:
    """Loads/saves user configuration with sane defaults."""

    def __init__(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        TMP_DIR.mkdir(parents=True, exist_ok=True)
        self._data = self._load()

    def _load(self) -> dict:
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
                user = json.load(fh)
            if not isinstance(user, dict):
                user = {}
        except (OSError, ValueError):
            user = {}
        return _deep_merge(DEFAULTS, user)

    def save(self):
        with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(self._data, fh, indent=2, sort_keys=True)

    def get(self, section: str, key: str, fallback=None):
        try:
            return self._data[section][key]
        except KeyError:
            return fallback if fallback is not None else DEFAULTS.get(section, {}).get(key)

    def set(self, section: str, key: str, value):
        self._data.setdefault(section, {})[key] = value
        self.save()

    # -- scan cache helpers -------------------------------------------------
    def save_scan(self, data: dict):
        with open(SCAN_CACHE, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)

    def load_scan(self) -> dict:
        try:
            with open(SCAN_CACHE, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}
