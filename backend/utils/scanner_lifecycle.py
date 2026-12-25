"""Which tool processes belong to which scan, and how they are stopped.

WHY: killing only the direct child left its children running, and a timeout or
cancel of the coroutine left the thread that started the tool running (platform
/V8). Every tool gets a process group of its own, and the group is recorded on
the scope of the scan that started it.
"""

from __future__ import annotations

import asyncio
import atexit
import os
import shutil
import signal
import tempfile
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from pathlib import Path

GRACE_S = 2.0
_POLL_S = 0.02

# pgid -> a call that reaps the child if it has ended (a zombie keeps its group alive).
Groups = dict[int, Callable[[], object]]


class ScanProcessesStopped(RuntimeError):
    """The scan was cancelled or ran out of time: its tools are stopped and no more are started."""


def _signal_group(pgid: int, sig: int) -> bool:
    """False once nothing is left in the group."""
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):  # macOS says EPERM for a group of zombies only
        return False
    return True


def _wait_gone(groups: Groups, seconds: float) -> Groups:
    deadline = time.monotonic() + seconds
    left = dict(groups)
    while left:
        for reap in left.values():
            reap()
        left = {pgid: reap for pgid, reap in left.items() if _signal_group(pgid, 0)}
        if not left or time.monotonic() >= deadline:
            break
        time.sleep(_POLL_S)
    return left


def _ask_to_end(groups: Groups) -> Groups:
    return {pgid: reap for pgid, reap in groups.items() if _signal_group(pgid, signal.SIGTERM)}


def _kill_after_grace(groups: Groups) -> None:
    for pgid in _wait_gone(groups, GRACE_S):
        _signal_group(pgid, signal.SIGKILL)
    _wait_gone(groups, GRACE_S)


def terminate_groups(groups: Groups) -> None:
    """TERM, a short grace, then KILL. Returns when the groups are gone."""
    _kill_after_grace(_ask_to_end(groups))


def begin_terminate(groups: Groups) -> threading.Thread | None:
    """TERM now; the grace and the KILL on a thread, so the event loop is never held up."""
    alive = _ask_to_end(groups)
    if not alive:
        return None
    thread = threading.Thread(target=_kill_after_grace, args=(alive,), daemon=True)
    thread.start()
    return thread


async def _joined(thread: threading.Thread | None) -> None:
    """Wait for the kill even when cancelled again: the checkout is removed after this."""
    cancelled = False
    while thread is not None and thread.is_alive():
        try:
            await asyncio.sleep(_POLL_S)
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError


async def terminate_groups_async(groups: Groups) -> None:
    await _joined(begin_terminate(groups))


class ProcessScope:
    """The tools of one scan, or of one step inside it. Stopping it stops everything below."""

    def __init__(self, parent: ProcessScope | None = None, scan_id: str | None = None) -> None:
        self.parent, self.scan_id = parent, scan_id
        self.isolation: str | None = None  # the weakest level of anything started here
        self._stopped = False
        self._groups: Groups = {}
        self._children: list[ProcessScope] = []
        self._home: Path | None = None
        self._lock = threading.RLock()
        if parent is not None:
            with parent._lock:
                parent._children.append(self)

    @property
    def stopped(self) -> bool:
        return self._stopped or (self.parent is not None and self.parent.stopped)

    def home_root(self) -> Path:
        """A private directory for this scan, shared by all its steps."""
        if self.parent is not None:
            return self.parent.home_root()
        with self._lock:
            if self._home is None:
                self._home = Path(tempfile.mkdtemp(prefix="fkx-scan-home-")).resolve()
            return self._home

    def record(self, level: str) -> None:
        if self.isolation != "env_only":
            self.isolation = level

    def add(self, pgid: int, reap: Callable[[], object]) -> None:
        """Raises when the scan is stopped; the caller then ends what it has just started."""
        with self._lock:
            self._groups[pgid] = reap
            if self.stopped:  # stopped between the check and the start
                del self._groups[pgid]
                raise ScanProcessesStopped("The scan was stopped while a tool was starting")

    # A group stays listed until it is gone, so that a scope closing meanwhile waits for it too.
    def remove(self, pgid: int) -> None:
        """Stop whatever the tool left running and forget it."""
        if reap := self._groups.get(pgid):
            terminate_groups({pgid: reap})
            self._groups.pop(pgid, None)

    async def aremove(self, pgid: int) -> None:
        if reap := self._groups.get(pgid):
            await terminate_groups_async({pgid: reap})
            self._groups.pop(pgid, None)

    def _collect(self) -> Groups:
        with self._lock:
            found, children = dict(self._groups), list(self._children)
        for child in children:
            found.update(child._collect())
        return found

    def stop(self) -> threading.Thread | None:
        """Does not wait: TERM is sent now, and the returned thread sees to the rest."""
        self._stopped = True
        return begin_terminate(self._collect())

    def _discard(self) -> None:
        if self.parent is not None:
            with self.parent._lock:
                if self in self.parent._children:
                    self.parent._children.remove(self)
        elif self._home is not None:
            shutil.rmtree(self._home, ignore_errors=True)

    def close(self) -> None:
        if thread := self.stop():
            thread.join()
        self._discard()

    async def aclose(self) -> None:
        try:
            await _joined(self.stop())
        finally:
            self._discard()


# Tools started outside any scan (health checks). Never stopped.
_default = ProcessScope()
_current: ContextVar[ProcessScope] = ContextVar("scanner_process_scope", default=_default)
_scans: dict[str, set[ProcessScope]] = {}
_scans_lock = threading.Lock()


def current_scope() -> ProcessScope:
    return _current.get()


def enter(scan_id: str | None = None) -> ProcessScope:
    """Make a new scope current. A scan's own scope is never a child of the never-stopped default."""
    parent = _current.get()
    scope = ProcessScope(None if parent is _default else parent, scan_id)
    _current.set(scope)
    if scan_id:
        with _scans_lock:
            _scans.setdefault(scan_id, set()).add(scope)
    return scope


def _unlist(scope: ProcessScope, previous: ProcessScope) -> None:
    if _current.get() is scope:
        _current.set(previous)
    if scope.scan_id:
        with _scans_lock:
            left = _scans.get(scope.scan_id, set())
            left.discard(scope)
            if not left:
                _scans.pop(scope.scan_id, None)


def leave(scope: ProcessScope, previous: ProcessScope) -> None:
    _unlist(scope, previous)
    scope.close()


@contextmanager
def process_scope(scan_id: str | None = None) -> Iterator[ProcessScope]:
    """Tools started inside are stopped, with their children, when the block ends for any reason."""
    previous = _current.get()
    scope = enter(scan_id)
    try:
        yield scope
    finally:
        leave(scope, previous)


@asynccontextmanager
async def scanner_scope(scan_id: str | None = None) -> AsyncIterator[ProcessScope]:
    """``process_scope`` for coroutines: waiting for a stubborn tool does not stall the loop."""
    previous = _current.get()
    scope = enter(scan_id)
    try:
        yield scope
    finally:
        try:
            await scope.aclose()
        finally:
            _unlist(scope, previous)


@contextmanager
def outside_scan() -> Iterator[None]:
    """For probes whose answer is cached for the whole process: a stopped scan must not decide it."""
    token = _current.set(_default)
    try:
        yield
    finally:
        _current.reset(token)


def stop_scan(scan_id: str) -> bool:
    with _scans_lock:
        scopes = list(_scans.get(scan_id, ()))
    for scope in scopes:
        scope.stop()
    return bool(scopes)


@atexit.register
def _stop_everything() -> None:
    """A new session no longer gets the terminal's Ctrl-C, so take the tools down with us."""
    with _scans_lock:
        scopes = [scope for found in _scans.values() for scope in found]
    for thread in [scope.stop() for scope in [*scopes, _default]]:
        if thread:
            thread.join()
    if _default._home is not None:
        shutil.rmtree(_default._home, ignore_errors=True)
