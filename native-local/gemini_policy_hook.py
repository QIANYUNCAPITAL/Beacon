"""Exclusive temporary project hook; original Beacon owns all rule decisions."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path

from work_policy import digest_files, hook_command
from policy_feedback import atomic_json


@contextmanager
def project_hook(c, reviewed, directory):
    store = Path(c['home']).parent / 'work-policy'
    if reviewed['project'] != c['project'] or reviewed['store'] != str(store):
        raise ValueError('规则版本不属于该项目')
    rules = store / 'releases' / reviewed['generation'] / 'rules'
    if any(p.is_symlink() for p in [store, store / 'releases', rules.parent]):
        raise ValueError('规则版本父目录不能是符号链接')
    if digest_files(rules) != reviewed['current_files']:
        raise ValueError('已审阅规则文件已变化')
    lock_path = store / 'gemini-project-hook.lock'
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('本项目已有Gemini规则任务；不并发修改项目Hook')
        agents = Path(c['project']) / '.agents'
        try:
            agents.mkdir(mode=0o700)
        except FileExistsError:
            pass
        fd = os.open(agents, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            data = (json.dumps({'beacon-endpoint': {'PreToolUse': [{'matcher': '*', 'hooks': [
                {'type': 'command', 'command': hook_command(c, store, 'antigravity', reviewed['generation'], reviewed.get('allowances_enabled',False),reviewed.get('failure_mode','allow')),
                 'timeout': 10}]}]}}, ensure_ascii=False, indent=2) + '\n').encode()
            journal = directory / 'gemini-hook-lease.json'
            metadata = {'project': c['project'], 'hook': str(agents / 'hooks.json'),
                        'generation': reviewed['generation'], 'sha256': hashlib.sha256(data).hexdigest(),
                        'state': 'preparing', 'limits': '同项目其他Gemini也可能加载此Hook；SIGKILL/断电不能自动清理，遗留文件拒绝覆盖'}
            atomic_json(str(journal), metadata)
            try:
                owned_fd = os.open('hooks.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            except FileExistsError:
                raise ValueError('项目已有.agents/hooks.json；保持原文件，不合并或覆盖，先审阅已有配置')
            identity = os.fstat(owned_fd)
            complete = False
            try:
                with os.fdopen(owned_fd, 'wb') as stream:
                    stream.write(data); stream.flush(); os.fsync(stream.fileno())
                complete = True
                metadata.update(state='installed', device=identity.st_dev, inode=identity.st_ino)
                atomic_json(str(journal), metadata)
                yield metadata
            finally:
                if metadata.get('retain_hook'):
                    metadata['state'] = 'needs-process-cleanup'
                    atomic_json(str(journal), metadata)
                    raise ValueError('宿主进程组未确认停止，保留Hook；先核对宿主再显式恢复')
                saved = json.loads(journal.read_text())
                if saved.get('child_pgid'):
                    metadata['child_pgid'] = saved['child_pgid']
                # A changed/replaced file belongs to another writer. Preserve it and fail visibly.
                check_fd = os.open('hooks.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                with os.fdopen(check_fd, 'rb') as stream:
                    current = os.fstat(stream.fileno())
                    actual = stream.read(len(data) + 1) if stat.S_ISREG(current.st_mode) else None
                    unchanged = stat.S_ISREG(current.st_mode) and (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino) and (actual == data if complete else actual is not None and data.startswith(actual))
                if not unchanged or agents.is_symlink() or os.stat(agents).st_ino != os.fstat(fd).st_ino:
                    metadata['state'] = 'cleanup-conflict'
                    atomic_json(str(journal), metadata)
                    raise ValueError('项目Hook或目录被其他写入者改变；保留现场，禁止覆盖清理')
                latest = os.stat('hooks.json', dir_fd=fd, follow_symlinks=False)
                if (latest.st_dev, latest.st_ino) != (identity.st_dev, identity.st_ino):
                    raise ValueError('清理前Hook被替换；保留现场')
                os.unlink('hooks.json', dir_fd=fd)
                metadata.update(state='removed', rules_unchanged=digest_files(rules) == reviewed['current_files'])
                atomic_json(str(journal), metadata)
                if not metadata['rules_unchanged']:
                    raise ValueError('运行过程中规则文件已变化；本次策略完整性需人工核对')
        finally:
            os.close(fd)


def record_child(directory, pid, metadata=None):
    journal = directory / 'gemini-hook-lease.json'
    data = metadata if metadata is not None else json.loads(journal.read_text())
    data['child_pgid'] = pid
    atomic_json(str(journal), data)


def recover(c, directory):
    """Explicit recovery only after the recorded native process group is gone."""
    journal = directory / 'gemini-hook-lease.json'
    if journal.is_symlink():
        raise ValueError('恢复记录不能是符号链接')
    data = json.loads(journal.read_text())
    if data.get('state') not in ['installed', 'needs-process-cleanup']:
        raise ValueError('记录不处于可恢复的已安装状态')
    expected = Path(c['project']) / '.agents/hooks.json'
    if data.get('project') != c['project'] or data.get('hook') != str(expected):
        raise ValueError('恢复记录不属于本项目')
    lock_path = Path(c['home']).parent / 'work-policy/gemini-project-hook.lock'
    with os.fdopen(os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW), 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('项目规则任务仍持锁，不能恢复')
        if not data.get('child_pgid'):
            raise ValueError('没有完整宿主进程组记录，无法自动证明无残留客户端；保留现场待人工核对')
        if data.get('child_pgid'):
            try:
                os.killpg(data['child_pgid'], 0)
            except ProcessLookupError:
                pass
            else:
                raise ValueError('记录的宿主进程组仍存在；先在原终端停止并核对，不按记录PID杀进程')
        fd = os.open(expected.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            check = os.open('hooks.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(check, 'rb') as stream:
                st = os.fstat(stream.fileno())
                content = stream.read(65537) if stat.S_ISREG(st.st_mode) else b''
            if (st.st_dev, st.st_ino) != (data.get('device'), data.get('inode')) or hashlib.sha256(content).hexdigest() != data['sha256']:
                raise ValueError('遗留Hook身份或内容不符，保留现场，不自动清理')
            latest = os.stat('hooks.json', dir_fd=fd, follow_symlinks=False)
            if (latest.st_dev, latest.st_ino) != (st.st_dev, st.st_ino):
                raise ValueError('恢复前Hook被替换；保留现场')
            os.unlink('hooks.json', dir_fd=fd)
            data['state'] = 'explicitly-recovered'
            atomic_json(str(journal), data)
            return data
        finally:
            os.close(fd)
