"""Final report composition.

The session TXT is written live by session.Session; here we add the closing
material: optional LLM-generated executive summary + structured findings,
then finalize the file on graceful shutdown.
"""

import datetime

from .ollama_client import OllamaClient

LLM_SYSTEM = (
    "You are a red-team report writer. Given a raw session log excerpt from an "
    "offensive security operation on a wireless network, write a short "
    "executive summary (max 12 lines): what was targeted, what succeeded, "
    "credentials/PINs recovered if any, and 2-3 next-step recommendations. "
    "Plain text, no markdown."
)


def _findings_block(session) -> str:
    if not session.findings:
        return "(no findings recorded)"
    return "\n".join(f"  [{cat}] {text}" for cat, text in session.findings)


def llm_summary(app, context_limit: int = 150):
    """Ask the local model for an executive summary. Returns text or None."""
    cfg = app.config.get("ollama")
    if not cfg or not cfg.get("enabled"):
        return None
    client = OllamaClient(cfg.get("host"), cfg.get("model"))
    reachable, _models = client.ping()
    if not reachable:
        return None
    context = app.session.context_text(limit=context_limit)
    if not context.strip():
        return None
    ok, text = client.generate(context, system=LLM_SYSTEM)
    return text.strip() if ok else None


def write_closing_report(app, use_llm: bool = False):
    """Append the closing report into the session file.

    Returns the path of the session file.
    """
    session = app.session
    session.section("CLOSING REPORT")
    session.kv("session_file", str(session.path))
    session.kv("ended", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    if use_llm:
        summary = llm_summary(app)
        if summary:
            session._write("")
            session._write("AI EXECUTIVE SUMMARY (local LLM):")
            for line in summary.splitlines():
                session._write("  " + line)
            session.event("report: LLM executive summary generated", "OK")
        else:
            session.event("report: LLM summary skipped (unavailable)", "WARN")

    session._write("")
    session._write("FINDINGS:")
    session._write(_findings_block(session))
    return session.path
