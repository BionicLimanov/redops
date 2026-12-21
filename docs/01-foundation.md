# 01 — Foundation: config, runner, session, sysinfo

Status board:

- [x] `redops/config.py` — paths, defaults, JSON config, scan cache
- [x] `redops/runner.py` — subprocess registry, streaming, cancellation
- [x] `redops/session.py` — one-TXT-per-session logger
- [x] `redops/sysinfo.py` — capability auto-detection with cache
- [ ] Device verification (see 06-testing-release.md)

## Spec

### config.py
- State dir: `~/.redops` (env override `REDOPS_HOME`). Project logs:
  `<project>/logs`.
- `Config` merges user JSON over `DEFAULTS` (ollama host/model, attack
  timings, logging flags). Scan cache stored at `~/.redops/last_scan.json`
  so attack wizards can offer previously discovered targets.

### runner.py
- Global `CANCEL` event + process registry (`_PROCS`).
- `run()` — captured execution with timeout + cancel checks.
- `run_stream()` — line-by-line streaming (`on_line` callback feeds the
  session log), stops on exit/timeout/cancel, keeps a 400-line tail for
  result parsing (PIN extraction etc.).
- `kill_active_processes()` — SIGTERM to process groups, SIGKILL after grace.
- `active_count()` — used by the CLI signal handler to decide whether Ctrl+C
  should kill an engine or interrupt a prompt.
- All processes use `start_new_session=True` (POSIX) so the whole group dies.

### session.py
- File: `logs/SESS_<YYYY-mm-dd_HH-MM-SS>_OP.txt`, opened line-buffered.
- API: `event()`, `tool_line()`, `section()`, `finding()`, `kv()`,
  `context_text()` (ring buffer of last 200 events for the LLM),
  `finalize()` (summary + findings + footer).
- Thread-safe (MITM runs sslstrip in a thread).

### sysinfo.py
- Detects: root (`geteuid` / `su -c id -u`), wireless interfaces
  (`/sys/class/net`, `/proc/net/wireless`), monitor feasibility, tool
  presence (`TOOLS` dict), bluetooth powered state, Ollama reachability.
- Cached in `~/.redops/device_profile.json` (TTL 1 h); `collect(force=True)`
  from menu option 8.

## Acceptance criteria

- [x] No third-party imports anywhere in `redops/`.
- [x] Running on a non-Termux host (Windows dev box) must not crash:
      detection returns empty/unknown gracefully.
- [x] SIGINT during a streamed engine terminates the engine group within
      ~2 s and the session log records the stop.
- [ ] On device: capability summary matches reality (verify T-01).
