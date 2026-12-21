# 05 — Ollama integration (assistant + report summary)

Status board:

- [x] `redops/ollama_client.py` — stdlib HTTP client (`/api/tags`,
      `/api/generate`, `/api/chat`, non-streaming)
- [x] `redops/assistant.py` — interactive copilot with session context
      commands (`/status`, `/targets`, `/clear`, `/exit`)
- [x] `redops/report.py` — LLM executive summary (manual via menu 7 and
      automatic on shutdown when Ollama is reachable)
- [ ] Device verification with the real model (T-07)

## Spec

- Model/host configurable in `~/.redops/config.json`:
  `ollama.host` (default `http://127.0.0.1:11434`), `ollama.model`
  (default `qwen3.5:0.8b`), `ollama.enabled`.
- Assistant injects a compact session snapshot (last events/findings/data)
  as system context on the first user turn; history trimmed to last 8
  messages for the small model's context window.
- Report summary prompt: red-team report writer, max 12 lines, plain text.
- Failures are never fatal: unreachable Ollama → warning + deterministic
  report only.
- If the configured model tag is missing, the assistant lists local models
  and offers to fall back to the first available one (y/N prompt).

## Acceptance criteria

- [x] No crash / hang when Ollama is down (3-4 s timeouts).
- [x] Assistant lists available models when the configured one is missing.
- [ ] On device: summary quality acceptable with qwen3.5:0.8b (T-07). If the
      0.8b model rambles, tighten the prompt or reduce context limit.

## Known follow-ups

- Streaming responses for the assistant (nice-to-have; current client is
  non-streaming for simplicity on small hardware).
- Token/context tuning per device RAM.
