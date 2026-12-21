"""Minimal Ollama HTTP client (stdlib only, no external deps).

Used for two features:
  1. automatic executive summary of a session (report.py)
  2. interactive assistant (assistant.py)
"""

import json
import urllib.error
import urllib.request


class OllamaClient:
    def __init__(self, host: str, model: str, timeout: int = 120):
        self.host = host.rstrip("/")
        self.model = model
        self.timeout = timeout

    def _post(self, path: str, payload: dict):
        url = self.host + path
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "ignore"))

    def ping(self):
        """Returns (reachable, [model names])."""
        try:
            req = urllib.request.Request(
                self.host + "/api/tags",
                headers={"Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", "ignore"))
            return True, [m.get("name", "") for m in data.get("models", [])]
        except Exception:
            return False, []

    def has_model(self, name: str) -> bool:
        _, models = self.ping()
        return any(m == name or m.split(":")[0] == name.split(":")[0] for m in models)

    def generate(self, prompt: str, system: str = None):
        """Non-streaming generation. Returns (ok, text_or_error)."""
        payload = {"model": self.model, "prompt": prompt, "stream": False}
        if system:
            payload["system"] = system
        try:
            data = self._post("/api/generate", payload)
            return True, data.get("response", "")
        except urllib.error.URLError as exc:
            return False, f"ollama unreachable: {exc}"
        except Exception as exc:
            return False, f"generation failed: {exc}"

    def chat(self, messages):
        """Non-streaming chat. Returns (ok, text_or_error)."""
        payload = {"model": self.model, "messages": messages, "stream": False}
        try:
            data = self._post("/api/chat", payload)
            return True, data.get("message", {}).get("content", "")
        except urllib.error.URLError as exc:
            return False, f"ollama unreachable: {exc}"
        except Exception as exc:
            return False, f"chat failed: {exc}"
