"""Explicit project profiles; metadata only, never reads client sessions or starts tools."""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from local_env import ROOT

STORE = ROOT / 'profiles'


def identity(path):
    return hashlib.sha256(str(path).encode()).hexdigest()


def canonical(path):
    p = Path(path).expanduser().resolve(strict=True)
    if not p.is_dir():
        raise ValueError('项目路径必须为已有目录')
    return p


@contextlib.contextmanager
def locked():
    if STORE.is_symlink():
        raise ValueError('配置存储不能是符号链接')
    STORE.mkdir(mode=0o700, exist_ok=True)
    with (STORE / '.lock').open('a') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def write(meta):
    directory = STORE / identity(meta['path'])
    if directory.is_symlink():
        raise ValueError('项目配置目录不能是符号链接')
    directory.mkdir(mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, directory / 'meta.json')
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def profiles():
    result = []
    if not STORE.exists():
        return result
    for directory in sorted(STORE.iterdir()):
        if not re.fullmatch('[0-9a-f]{64}', directory.name):
            continue
        p = directory / 'meta.json'
        if directory.is_symlink() or p.is_symlink():
            raise ValueError('项目配置不接受符号链接')
        meta = json.loads(p.read_text())
        if meta.get('schema') != 1 or identity(meta['path']) != directory.name:
            raise ValueError('项目配置身份不匹配')
        if not isinstance(meta.get('enabled'), bool):
            raise ValueError('项目启用状态无效')
        result.append(meta)
    return result


def find(label):
    found = [m for m in profiles() if m['label'] == label]
    if len(found) != 1:
        raise ValueError('项目名称不存在或不唯一')
    return found[0]


def check_ports(frontend, backend, metas, own=None):
    if any(type(x) is not int or not 1024 <= x <= 65535 for x in (frontend, backend)) or frontend == backend:
        raise ValueError('前后端端口必须不同，范围1024–65535')
    used = set()
    for m in metas:
        if m['path'] != own:
            used.update([m['dashboard_port'], m['backend_port']])
    if frontend in used or backend in used:
        raise ValueError('端口已由另一个项目或旧演示配置占用')


def register(label, path, frontend, backend):
    if not label.strip() or len(label) > 80 or any(c in label for c in '\x00\r\n'):
        raise ValueError('项目名称须为1–80个字符，不能含换行或空字符')
    project = canonical(path)
    if project == STORE or STORE in project.parents:
        raise ValueError('不能将配置存储目录作为采集项目')
    with locked():
        metas = profiles()
        for m in metas:
            if m['label'] == label or m['path'] == str(project):
                if m['label'] == label and m['path'] == str(project):
                    if m['dashboard_port'] != frontend or m['backend_port'] != backend:
                        raise ValueError('项目已登记但端口不一致，未修改原配置')
                    return m
                raise ValueError('项目名称或路径已经登记')
        check_ports(frontend, backend, metas)
        meta = dict(schema=1, label=label, path=str(project), enabled=False,
                    dashboard_port=frontend, backend_port=backend,
                    created=datetime.datetime.now(datetime.timezone.utc).isoformat())
        write(meta)
        return meta


def set_enabled(label, enabled, confirm_path=None):
    with locked():
        meta = find(label)
        if enabled:
            if confirm_path is None or str(canonical(confirm_path)) != meta['path']:
                raise ValueError('启用必须用--confirm-path确认同一项目的准确路径')
            check_ports(meta['dashboard_port'], meta['backend_port'], profiles(), own=meta['path'])
        meta['enabled'] = enabled
        write(meta)
        return meta


def resolve_profile(label=None, require_enabled=True):
    if label is None:raise ValueError('请用 --profile 明确选择已登记项目，或通过 python3 beacon.py start 启动')
    meta = find(label)
    if require_enabled and not meta['enabled']:
        raise ValueError('项目未启用')
    directory = STORE / identity(meta['path'])
    return dict(meta, project=meta['path'], home=str(directory / 'home'),
                log=str(directory / 'logs/runtime.jsonl'), state=str(directory / 'state/claude.json'),
                codex_state=str(directory / 'state/codex.json'), gemini_state=str(directory / 'state/gemini.json'),
                claude_project_dir=str(Path.home() / '.claude/projects' / re.sub('[^a-zA-Z0-9]', '-', meta['path'])),
                codex_dir=str(Path.home() / '.codex'), codex_index_db=str(Path.home() / '.codex/state_5.sqlite'),
                gemini_brain_dir=str(Path.home() / '.gemini/antigravity-cli/brain'))


def main():
    parser = argparse.ArgumentParser(description='Beacon项目登记；本步骤不启动采集、不修改目标项目')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('register')
    p.add_argument('label'); p.add_argument('--path', required=True)
    p.add_argument('--frontend-port', type=int, required=True); p.add_argument('--backend-port', type=int, required=True)
    for name in ['show', 'enable', 'disable']:
        p = sub.add_parser(name); p.add_argument('label')
        if name == 'enable': p.add_argument('--confirm-path', required=True)
    sub.add_parser('list')
    a = parser.parse_args()
    try:
        if a.command == 'register': result = register(a.label, a.path, a.frontend_port, a.backend_port)
        elif a.command == 'list': result = profiles()
        elif a.command == 'show':
            import profile_runtime
            result = resolve_profile(a.label, require_enabled=False)
            roles = profile_runtime.status(result)
            result.update(project_exists=Path(result['project']).is_dir(), runtime=roles,
                          runtime_status=profile_runtime.summarize(roles),
                          note='仅反映受管包装进程的租约与其回执，不代表后端健康；持久MCP不受监管，'
                               '停用只停止采集/看板并阻止新的MCP启动，不影响已打开的MCP只读会话')
        else: result = set_enabled(a.label, a.command == 'enable', getattr(a, 'confirm_path', None))
        pending = []
        if a.command == 'disable':
            import profile_runtime
            try:
                pending = profile_runtime.wait_released(result, timeout=12.0)
                result['runtime_stop'] = 'pending' if pending else 'stopped'
                result['still_running'] = pending
            except (ValueError, OSError) as error:
                result['runtime_stop'] = 'failed'
                result['error'] = str(error)
                pending = ['unknown']
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if pending:
            raise SystemExit(2)
    except (ValueError, OSError, KeyError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
