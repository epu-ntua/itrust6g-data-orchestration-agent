"""Per-run log isolation for DOA workflow runs.

Every processing run has one stable ``task_id`` (see
``process_alert_workflow`` in ``app/main.py``). This module makes each run's log
output:

1. **Identifiable in the shared stream** — a :class:`logging.Filter` stamps the
   current run's ``task_id`` onto every record via a :class:`contextvars.ContextVar`,
   so the console format ``... - [<task_id>] <message>`` marks which run each line
   belongs to (``[-]`` for non-run / startup lines).
2. **Captured to its own file** — ``logs/runs/<task_id>.log``, written by a per-run
   :class:`logging.FileHandler` whose own filter accepts ONLY that run's records, so
   concurrently-running async workflows never cross-contaminate each other's files.

The whole feature is gated by ``DOA_RUN_LOGS`` (default on); with it off, no files
are written and the console format is left unchanged (prior behaviour).

Handlers are created per-run (not at import) so a forked gunicorn worker never
inherits a shared open file descriptor.

Worker threads: ``ThreadPoolExecutor`` workers do not inherit the contextvar, so
their log lines would tag ``[-]`` and miss the per-run file. Wrap the worker body
in :func:`use_task_id` (seeded from :func:`current_task_id` on the calling thread)
to propagate the run context — the SIEM parallel PID lookup does this. Any NEW
raw-thread code must do the same; ``asyncio.to_thread`` already propagates context
and needs no wrapping.
"""
from __future__ import annotations

import logging
import os
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Any, Dict, Iterator, List, Optional

# Current run's task_id, per async task. "-" means "no active run" (startup,
# background housekeeping, thread-pool workers that didn't inherit the context).
_current_task_id: ContextVar[str] = ContextVar("doa_task_id", default="-")

# Feature flag + destination. Read as module globals so tests can monkeypatch them.
DOA_RUN_LOGS = os.getenv("DOA_RUN_LOGS", "true").strip().lower() in {"1", "true", "yes", "on"}
RUN_LOG_DIR = os.getenv("DOA_RUN_LOG_DIR", "logs/runs").strip() or "logs/runs"

# Console + file format once the feature is on. Callers pass this into
# install_emoji_formatter so stdout carries the [task_id] tag too.
LOG_FMT = "%(asctime)s - %(levelname)s - [%(task_id)s] %(message)s"

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_name(task_id: str) -> str:
    """Sanitise a task_id into a filesystem-safe basename (no path traversal)."""
    cleaned = _SAFE_NAME.sub("_", str(task_id)).strip("._") or "run"
    return cleaned[:200]


class TaskIdFilter(logging.Filter):
    """Stamp ``record.task_id`` from the contextvar when it is not already set.

    Attached to the root handlers so ``%(task_id)s`` is always resolvable (never a
    ``KeyError``), and so per-run file handlers can filter on it.
    """

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        if not hasattr(record, "task_id"):
            record.task_id = _current_task_id.get()
        return True


class _TaskMatchFilter(logging.Filter):
    """Accept only records belonging to one specific run's ``task_id``."""

    def __init__(self, task_id: str) -> None:
        super().__init__()
        self._task_id = task_id

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        tid = getattr(record, "task_id", None) or _current_task_id.get()
        return tid == self._task_id


def set_run_context(task_id: str) -> Token:
    """Bind *task_id* as the current run for this async task. Returns a reset token."""
    return _current_task_id.set(str(task_id))


def reset_run_context(token: Optional[Token]) -> None:
    if token is None:
        return
    try:
        _current_task_id.reset(token)
    except Exception:  # noqa: BLE001 — token from a different context; best-effort
        pass


def current_task_id() -> str:
    """Return the task_id bound to the current context ('-' when no run is active)."""
    return _current_task_id.get()


@contextmanager
def use_task_id(task_id: str) -> Iterator[None]:
    """Bind *task_id* for the duration of the block, then restore.

    Use this to carry the run context into worker threads that do NOT inherit
    contextvars (e.g. ``ThreadPoolExecutor``): capture ``current_task_id()`` on the
    calling thread, then ``with use_task_id(tid):`` inside each worker so its log
    lines are tagged and land in the run's file instead of tagging ``[-]``.
    """
    token = _current_task_id.set(str(task_id))
    try:
        yield
    finally:
        reset_run_context(token)


def install_run_logging() -> TaskIdFilter:
    """Attach :class:`TaskIdFilter` to every root handler. Idempotent-ish: safe to
    call once at startup. Returns the filter instance."""
    root = logging.getLogger()
    filt = TaskIdFilter()
    for handler in root.handlers:
        # Avoid stacking duplicate TaskIdFilters on repeated calls.
        if not any(isinstance(f, TaskIdFilter) for f in handler.filters):
            handler.addFilter(filt)
    return filt


def start_run_logfile(task_id: str) -> Optional[logging.Handler]:
    """Create + attach a per-run file handler for *task_id*.

    Returns the handler (pass it to :func:`end_run_logfile`), or ``None`` when the
    feature is disabled or the file could not be opened.
    """
    if not DOA_RUN_LOGS:
        return None
    try:
        os.makedirs(RUN_LOG_DIR, exist_ok=True)
        path = os.path.join(RUN_LOG_DIR, f"{_safe_name(task_id)}.log")
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.addFilter(TaskIdFilter())            # ensure record.task_id is set
        handler.addFilter(_TaskMatchFilter(str(task_id)))  # only this run's lines
        handler.setFormatter(logging.Formatter(LOG_FMT))
        logging.getLogger().addHandler(handler)
        return handler
    except Exception as exc:  # noqa: BLE001 — logging must never break a run
        logging.getLogger("doa.run_logging").debug(
            "Could not start run logfile for %s: %s", task_id, exc
        )
        return None


def end_run_logfile(handler: Optional[logging.Handler]) -> None:
    """Detach + close a per-run file handler. Safe to call with ``None``."""
    if handler is None:
        return
    try:
        logging.getLogger().removeHandler(handler)
    finally:
        try:
            handler.close()
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------- #
# Cleanup helpers (backing the /logs/runs HTTP endpoints)
# --------------------------------------------------------------------------- #
def _log_path(task_id: str) -> str:
    """Resolve the log path for *task_id*, confined to RUN_LOG_DIR."""
    return os.path.join(RUN_LOG_DIR, f"{_safe_name(task_id)}.log")


def list_run_logs() -> List[Dict[str, Any]]:
    """Return metadata for every per-run log file, newest first."""
    out: List[Dict[str, Any]] = []
    try:
        names = os.listdir(RUN_LOG_DIR)
    except FileNotFoundError:
        return out
    for name in names:
        if not name.endswith(".log"):
            continue
        path = os.path.join(RUN_LOG_DIR, name)
        try:
            st = os.stat(path)
        except OSError:
            continue
        out.append({
            "task_id": name[:-4],  # strip ".log"
            "size": st.st_size,
            "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
            "modified_epoch": st.st_mtime,
        })
    out.sort(key=lambda r: r.get("modified_epoch", 0), reverse=True)
    return out


def read_run_log(task_id: str) -> Optional[str]:
    """Return a run's log content, or ``None`` if it does not exist."""
    path = _log_path(task_id)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def delete_run_log(task_id: str) -> bool:
    """Delete one run's log file. Returns True if a file was removed."""
    path = _log_path(task_id)
    try:
        os.remove(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def purge_run_logs(older_than_hours: Optional[float] = None) -> int:
    """Delete run log files. With *older_than_hours* set, delete only files whose
    mtime is older than that; otherwise delete all. Returns the count deleted."""
    deleted = 0
    try:
        names = os.listdir(RUN_LOG_DIR)
    except FileNotFoundError:
        return 0
    cutoff = None
    if older_than_hours is not None:
        cutoff = time.time() - float(older_than_hours) * 3600.0
    for name in names:
        if not name.endswith(".log"):
            continue
        path = os.path.join(RUN_LOG_DIR, name)
        try:
            if cutoff is not None and os.stat(path).st_mtime >= cutoff:
                continue
            os.remove(path)
            deleted += 1
        except OSError:
            continue
    return deleted
