"""Subprocess runner: cancellation-aware, streaming, with a process registry.

Every spawned attack engine registers itself here so the global SIGINT
handler can terminate the whole process group cleanly (graceful shutdown).
"""

import os
import shlex
import signal
import subprocess
import threading
import time

# Set by the CLI signal handler; runners poll this to unwind.
CANCEL = threading.Event()

_PROCS = []
_LOCK = threading.Lock()

_IS_POSIX = os.name == "posix"


def _popen_kwargs():
    if _IS_POSIX:
        return {"start_new_session": True}
    return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}


def _register(proc):
    with _LOCK:
        _PROCS.append(proc)


def _unregister(proc):
    with _LOCK:
        try:
            _PROCS.remove(proc)
        except ValueError:
            pass


def _kill_group(proc, sig):
    try:
        if _IS_POSIX:
            os.killpg(os.getpgid(proc.pid), sig)
        else:
            proc.send_signal(sig)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except Exception:
            pass


def active_count() -> int:
    """Number of live registered processes (used by the signal handler)."""
    with _LOCK:
        return sum(1 for p in _PROCS if p.poll() is None)


def kill_active_processes(grace: float = 1.5):
    """Terminate then kill every registered live process group."""
    with _LOCK:
        procs = list(_PROCS)
    live = [p for p in procs if p.poll() is None]
    for p in live:
        _kill_group(p, signal.SIGTERM)
    deadline = time.time() + grace
    while time.time() < deadline:
        if all(p.poll() is not None for p in live):
            break
        time.sleep(0.05)
    for p in live:
        if p.poll() is None:
            _kill_group(p, signal.SIGKILL)


def _to_cmdlist(cmd):
    if isinstance(cmd, str):
        return shlex.split(cmd, posix=_IS_POSIX)
    return [str(c) for c in cmd]


class RunResult:
    """Outcome of a captured (non-streaming) command run."""

    def __init__(self, code, out, err, timed_out=False, cancelled=False):
        self.code = code
        self.out = out
        self.err = err
        self.timed_out = timed_out
        self.cancelled = cancelled

    @property
    def ok(self):
        return self.code == 0 and not self.cancelled and not self.timed_out

    def text(self):
        return (self.out or "") + (("\n" + self.err) if self.err else "")


def run(cmd, timeout=None, cwd=None, env=None, echo=False):
    """Run a command to completion, capturing output.

    Checks the global CANCEL event while waiting; on cancel the process
    group is terminated and the result is marked cancelled.
    """
    cmdlist = _to_cmdlist(cmd)
    proc = subprocess.Popen(
        cmdlist,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=env,
        **_popen_kwargs(),
    )
    _register(proc)
    timed_out = False
    cancelled = False
    start = time.time()
    try:
        while True:
            if CANCEL.is_set():
                cancelled = True
                _kill_group(proc, signal.SIGTERM)
                break
            if timeout is not None and (time.time() - start) > timeout:
                timed_out = True
                _kill_group(proc, signal.SIGTERM)
                break
            try:
                proc.wait(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                continue
        out, err = proc.communicate(timeout=5)
    except Exception:
        out, err = "", ""
    finally:
        _unregister(proc)
    code = proc.returncode if proc.returncode is not None else -1
    return RunResult(code, out or "", err or "", timed_out, cancelled)


def run_stream(cmd, timeout=None, cwd=None, env=None, on_line=None, echo_prefix=""):
    """Run a command streaming stdout+stderr line by line.

    Stops when the process exits, the timeout elapses, or CANCEL is set.
    Returns (returncode_or_None, cancelled, last_lines) where last_lines
    keeps the tail of the output for result parsing.
    """
    cmdlist = _to_cmdlist(cmd)
    proc = subprocess.Popen(
        cmdlist,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        cwd=cwd,
        env=env,
        **_popen_kwargs(),
    )
    _register(proc)
    cancelled = False
    timed_out = False
    start = time.time()
    tail = []
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\n")
            tail.append(line)
            if len(tail) > 400:
                tail = tail[-400:]
            if on_line:
                try:
                    on_line(line)
                except Exception:
                    pass
            if echo_prefix:
                print(f"{echo_prefix}{line}", flush=True)
            if CANCEL.is_set():
                cancelled = True
                _kill_group(proc, signal.SIGTERM)
                break
            if timeout is not None and (time.time() - start) > timeout:
                timed_out = True
                _kill_group(proc, signal.SIGTERM)
                break
        if not cancelled and not timed_out:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                _kill_group(proc, signal.SIGKILL)
                proc.wait(timeout=2)
    finally:
        _unregister(proc)
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass
    code = proc.returncode if proc.returncode is not None else -1
    return (None if cancelled else code), cancelled, tail
