"""RedOps - one-click offensive security toolkit for Termux / Android.

Design goals:
  * stdlib-only Python so it runs on stock Termux without pip
  * external attack engines (nmap, reaver, hcxdumptool, ...) are detected
    and invoked when present; everything degrades gracefully when missing
  * one session TXT log per run, graceful shutdown on Ctrl+C
  * optional local LLM assistance via Ollama (qwen3.5:0.8b)
"""

__version__ = "0.1.0"
APP_NAME = "redops"
