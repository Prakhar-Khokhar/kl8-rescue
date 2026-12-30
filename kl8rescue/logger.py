"""Tiny thread-safe logger used by every module.

``log()``   -> milestone line: console + log file (unless muted).
``vlog()``  -> verbose wire/protocol line: log file always, console only with
               ``--verbose`` (keeps the TUI/CLI readable, still full-fidelity
               in the on-disk log for debugging a failed run).
"""

import contextlib
import sys
import threading
import time

_lock = threading.RLock()
_state = {
    "file": None,      # open text file handle or None
    "console": True,   # print milestone lines to stdout
    "verbose": False,  # also print vlog lines to stdout
    "mute": 0,         # >0 suppresses console output (used during bulk verify)
}


def configure(logfile=None, verbose=False, console=True):
    """Open (or close) the run log.  Existing file handle is not closed here;
    CLI/TUI call close_log() explicitly on exit."""
    with _lock:
        _state["verbose"] = bool(verbose)
        _state["console"] = bool(console)
        if logfile:
            _state["file"] = open(logfile, "a", encoding="utf-8", buffering=1)
        else:
            _state["file"] = None


def close_log():
    with _lock:
        fh = _state.get("file")
        _state["file"] = None
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass


def log_path():
    fh = _state.get("file")
    return getattr(fh, "name", None) if fh is not None else None


def _emit(line):
    fh = _state.get("file")
    if fh is not None:
        try:
            fh.write(line + "\n")
            fh.flush()
        except Exception:
            pass
    if _state.get("console") and _state.get("mute", 0) == 0:
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        except Exception:
            pass


def log(msg):
    """Milestone message."""
    with _lock:
        _emit(f"[{time.strftime('%H:%M:%S')}] {msg}")


def vlog(msg):
    """Verbose protocol message (log file always, console only if verbose)."""
    with _lock:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        fh = _state.get("file")
        if fh is not None:
            try:
                fh.write(line + "\n")
                fh.flush()
            except Exception:
                pass
        if _state.get("verbose") and _state.get("console") and _state.get("mute", 0) == 0:
            try:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()
            except Exception:
                pass


@contextlib.contextmanager
def mute():
    """Suppress all console output inside the block (still written to log)."""
    with _lock:
        _state["mute"] += 1
    try:
        yield
    finally:
        with _lock:
            _state["mute"] = max(0, _state["mute"] - 1)
