"""Interactive assistant backed by the local Ollama model.

The assistant receives a compact snapshot of the current session (events,
findings, collected data) so it can answer questions about what has happened
and help plan the next attack.
"""

from .ollama_client import OllamaClient

SYSTEM_PROMPT = (
    "You are RedOps assistant, an embedded red-team copilot running on an "
    "Android device via Termux. You help the operator plan and understand "
    "wireless attacks (WPS pixie dust, PIN brute force, deauth jamming, "
    "ARP MITM, bluetooth). Be concise and practical. When the session "
    "context below is provided, use it to answer about the current operation."
)

HELP = """Commands:
  /status   show current session snapshot (sent to the model)
  /targets  show last scan targets cached on disk
  /clear    reset conversation history
  /exit     leave the assistant (back to main menu)"""


def _targets_brief(app):
    scan = app.config.load_scan()
    aps = scan.get("wifi", [])
    if not aps:
        return "no cached scan results"
    lines = []
    for ap in aps[:15]:
        lines.append(
            f"{ap.get('ssid', '?')} | {ap.get('bssid', '?')} | ch{ap.get('channel', '?')}"
            f" | {'WPS' if ap.get('wps') else 'no-WPS-flag'} | {ap.get('security', '?')}"
        )
    return "\n".join(lines)


def run_assistant(app):
    cfg = app.config.get("ollama", "model")
    host = app.config.get("ollama", "host")
    client = OllamaClient(host, cfg)

    reachable, models = client.ping()
    if not reachable:
        app.session.event("assistant: ollama not reachable", "WARN")
        print("\n[!] Ollama is not reachable. Start it first:")
        print("    ollama serve   (in another termux session)")
        return
    model_present = any(m == cfg or m.split(":")[0] == cfg.split(":")[0]
                        for m in models)
    if not model_present:
        print(f"\n[!] Model '{cfg}' not found locally. Available models:")
        for m in models:
            print(f"    - {m}")
        app.session.event(f"assistant: model {cfg} not found locally", "WARN")
        if models:
            try:
                choice = input(f"    Use '{models[0]}' instead? [y/N]: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                choice = ""
            if choice in ("y", "yes"):
                client.model = models[0]
                app.session.event(f"assistant: fell back to model {models[0]}", "WARN")
            else:
                print(f"    Tip: ollama pull {cfg}")
                return
        else:
            print(f"    Tip: ollama pull {cfg}")
            return

    app.session.section("OLLAMA ASSISTANT")
    print(f"\n=== RedOps Assistant ({cfg}) ===")
    print("Type /help for commands, /exit to leave.\n")

    history = [{"role": "system", "content": SYSTEM_PROMPT}]
    context_sent = False

    while True:
        try:
            user = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user:
            continue
        if user in ("/exit", "/quit", "exit"):
            break
        if user == "/help":
            print(HELP)
            continue
        if user == "/status":
            snap = app.session.context_text(limit=60) or "(session is empty)"
            print("--- session snapshot ---")
            print(snap)
            print("-------------------------")
            continue
        if user == "/targets":
            print(_targets_brief(app))
            continue
        if user == "/clear":
            history = [{"role": "system", "content": SYSTEM_PROMPT}]
            context_sent = False
            print("(history cleared)")
            continue

        # inject fresh session context on first user message of the turn
        if not context_sent:
            snap = app.session.context_text(limit=80)
            if snap:
                history.append({
                    "role": "system",
                    "content": "CURRENT SESSION CONTEXT:\n" + snap,
                })
                context_sent = True

        history.append({"role": "user", "content": user})
        print("thinking...", end="\r", flush=True)
        ok, text = client.chat(history[-8:])
        print(" " * 30, end="\r")
        if ok:
            history.append({"role": "assistant", "content": text})
            app.session.event("assistant: " + text.splitlines()[0][:100])
            print(f"redops> {text}\n")
        else:
            print(f"[!] {text}\n")

    app.session.event("assistant: session closed")
    print("(assistant exited)")
