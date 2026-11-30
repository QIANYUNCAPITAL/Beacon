"""Graceful lifecycle for named profiles: a per-profile/per-role flock lease held by the live wrapper.

No PID is ever signalled from a file. A wrapper only terminates its own subprocess.Popen child.
Status is derived by probing the lease with flock; the receipt file is informational and only
trusted while the lease is held. Receipt data describes the wrapper/child, NOT backend health.

Scope: persistent watch-claude/codex/gemini and the dashboard are supervised. Persistent MCP is
read-only and may have concurrent sessions, so it is NOT supervised: disabling stops collection and
the dashboard and blocks new named-profile MCP starts, but not already-open MCP reads. `--once`
syncs stay direct exec because they are bounded.
"""
import fcntl
import json
import os
import signal
import stat
import subprocess
import tempfile
import threading
import time

import profile_store as store

ROLES = ('claude', 'codex', 'gemini', 'dashboard')
POLL = 0.25


def runtime_dir(meta, create=False):
    directory = store.STORE / store.identity(meta['path'])
    runtime = directory / 'runtime'
    if store.STORE.is_symlink() or directory.is_symlink() or runtime.is_symlink():
        raise ValueError('项目运行状态目录不能是符号链接')
    if create:
        runtime.mkdir(mode=0o700, exist_ok=True)
    return runtime


def _open(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)  # CLOEXEC: children never inherit
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError('运行状态文件必须是普通文件')
    return fd


def lease_held(meta, role):
    """True if a live wrapper holds the lease. Probes flock; never trusts a PID."""
    path = runtime_dir(meta) / f'{role}.lease'
    if not os.path.lexists(path):
        return False
    fd = _open(path, os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(fd)


def _receipt(meta, role):
    path = runtime_dir(meta) / f'{role}.json'
    if not os.path.lexists(path):
        return None
    with os.fdopen(_open(path, os.O_RDONLY)) as f:
        try:
            data = json.load(f)
        except ValueError:
            return None
    return data if isinstance(data, dict) else None


def status(meta):
    """Per-role truthful status. child_running is what the live wrapper reported, not a PID probe."""
    result = {}
    for role in ROLES:
        try:
            held = lease_held(meta, role)
            entry = dict(wrapper_lease_held=held)
            if held:
                r = _receipt(meta, role) or {}
                entry.update(child_running=r.get('state') == 'child-running',
                             wrapper_reported_state=r.get('state'), since=r.get('updated'))
            result[role] = entry
        except (ValueError, OSError) as error:
            result[role] = dict(wrapper_lease_held=None, error=str(error))
    return result


def summarize(roles):
    if any(v.get('wrapper_lease_held') is None for v in roles.values()):
        return '无法完整检查运行状态'
    held = [r for r, v in roles.items() if v['wrapper_lease_held']]
    return ('受管包装进程持有租约: ' + ', '.join(held)) if held else '没有受管包装进程持有租约'


def wait_released(meta, timeout=5.0):
    """Roles whose lease is still held after a bounded wait (empty list = all closed)."""
    deadline = time.monotonic() + timeout
    while True:
        held = [r for r in ROLES if lease_held(meta, r)]
        if not held or time.monotonic() >= deadline:
            return held
        time.sleep(0.1)


class Managed:
    """Holds the role lease while enabled; a daemon monitor calls on_stop(reason) once on disable/config failure."""

    def __init__(self, label, role, on_stop, poll=POLL):
        self.label, self.role, self.on_stop, self.poll = label, role, on_stop, poll
        self.fd = self.meta = self.thread = None
        self.done = threading.Event()
        self.reason = None

    def __enter__(self):
        with store.locked():  # same global lock disable uses: enable check and lease are atomic vs disable
            meta = store.find(self.label)
            if not meta['enabled']:
                raise ValueError('项目未启用')
            runtime = runtime_dir(meta, create=True)
            fd = _open(runtime / f'{self.role}.lease', os.O_RDWR | os.O_CREAT)
            for attempt in range(5):  # a concurrent status probe may briefly hold a shared lock
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if attempt == 4:
                        os.close(fd)
                        raise ValueError(f'该项目的{self.role}已有受管进程在运行')
                    time.sleep(0.05)
        self.fd, self.meta = fd, meta
        try:
            self._write('wrapper-started')
        except BaseException:
            self._release()
            raise
        self.thread = threading.Thread(target=self._monitor, daemon=True)
        self.thread.start()
        return self

    def _write(self, state, child_pid=None):
        runtime = runtime_dir(self.meta)
        fd, tmp = tempfile.mkstemp(dir=runtime)
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(dict(state=state, wrapper_pid=os.getpid(), child_pid=child_pid,
                               updated=time.strftime('%Y-%m-%dT%H:%M:%S%z')), f)
            os.replace(tmp, runtime / f'{self.role}.json')
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def child_started(self, pid):
        self._write('child-running', pid)

    def child_exited(self):
        self._write('child-exited')

    def _monitor(self):
        while not self.done.wait(self.poll):
            try:
                with store.locked():
                    meta = store.find(self.label)
                if meta['path'] != self.meta['path']:
                    raise ValueError('项目路径已变化')
                reason = None if meta['enabled'] else 'disabled'
            except Exception as error:  # config unreadable/changed: fail closed
                reason = f'config-error: {error}'
            if reason:
                self.reason = reason
                self.on_stop(reason)
                return

    def _release(self):
        if self.fd is not None:
            os.close(self.fd)  # closing drops the flock
            self.fd = None

    def __exit__(self, *exc):
        self.done.set()
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join()
        try:
            self._write('exited')
        except (ValueError, OSError):
            pass
        self._release()
        return False


def supervise(label, role, argv, cwd, env, prepare=None, grace=10):
    """Run argv as our own direct Popen child under the lease; return an exit code."""
    stopping = threading.Event()
    box = dict(proc=None, signal=0)

    def request(reason):
        stopping.set()
        proc = box['proc']
        if proc is not None and proc.poll() is None:
            proc.terminate()

    def on_signal(signum, frame):
        box['signal'] = signum
        # Main loop performs cancellation; signal handler takes no threading locks.

    with Managed(label, role, request) as lease:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(signum, on_signal)
        proc = None
        try:
            if prepare:
                prepare()
            if not stopping.is_set() and not box['signal']:
                proc = subprocess.Popen(argv, cwd=cwd, env=env)  # close_fds default: lease not inherited
                box['proc'] = proc
                lease.child_started(proc.pid)
                if stopping.is_set():
                    proc.terminate()
                while proc.poll() is None and not box['signal'] and not stopping.wait(0.1):
                    pass
        finally:
            if proc is not None:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                lease.child_exited()
    if box['signal']:
        return 128 + box['signal']
    if lease.reason == 'disabled':
        return 0
    if lease.reason:
        return 1
    return proc.returncode if proc is not None else 0
