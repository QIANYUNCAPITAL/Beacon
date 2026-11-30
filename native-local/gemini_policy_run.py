"""Foreground native Gemini execution with original Beacon policy hooks."""
import json
import os
import signal
import subprocess
import sys
import time
from contextlib import contextmanager, nullcontext

from gemini_policy_hook import project_hook, record_child


@contextmanager
def termination_cleanup():
    previous = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)}
    pending = {}
    def interrupt(signum, frame):
        pending['signal'] = signum
    for s in previous:
        signal.signal(s, interrupt)
    try:
        yield pending
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)


class NativeCleanupError(ValueError):
    pass


def stop_owned(process):
    try:_stop_owned(process)
    except PermissionError as error:raise NativeCleanupError("系统拒绝核查宿主进程组，保留待检查状态，不认定已退出") from error


def _stop_owned(process):
    # The leader may already have exited while descendants remain in its group.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait()
        return
    end = time.monotonic() + 5
    while time.monotonic() < end:
        process.poll()
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            process.wait()
            return
        time.sleep(.05)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return
    raise NativeCleanupError('宿主进程组仍存在，保留Hook待核对')


def execute(c, directory, prompt, access, timeout, model, effort, reviewed):
    # Reuse the existing router account guard and native executable, not its queue.
    sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parent.parent/'router'))
    import dispatch as router
    account = router.verify_gemini_account(c['project'])
    env = os.environ.copy()
    for key in list(env):
        if key in router.CLEAR_ENV or key.startswith(('BEACON_', 'OTEL_')):
            env.pop(key, None)
    settings = {'agentMode': '' if access == 'read' else 'accept-edits',
                'allowNonWorkspaceAccess': False, 'useG1Credits': False,
                'permissions': {'allow':['mcp(beacon/'+t+')' for t in __import__('native_mcp').TOOLS],'deny': ['command(*)']}}
    if access == 'read':
        settings['permissions']['deny'].append('write_file(*)')
    args = [router.COMMANDS['gemini'], '--settings', json.dumps(settings), '--disable-slash-commands',
            '--sandbox', '--model', model, '--output-format', 'json', '--print-timeout', str(timeout) + 's', '-p', prompt]
    process = None
    with termination_cleanup() as pending:
        from native_mcp import gemini_config
        with gemini_config(c,directory) as mcp_lease, (project_hook(c, reviewed, directory) if reviewed else nullcontext({})) as lease:
            try:
                with (directory / 'native.json').open('w') as out, (directory / 'native.stderr').open('w') as err:
                    os.chmod(out.name, 0o600); os.chmod(err.name, 0o600)
                    from profile_store import locked, resolve_profile
                    with locked():
                        latest = resolve_profile(c['label'])
                        if latest['project'] != c['project']:
                            raise ValueError('执行前项目身份已变化')
                        if pending:
                            raise KeyboardInterrupt('启动前收到终止信号')
                        process = subprocess.Popen(args, cwd=c['project'], env=env, stdin=subprocess.DEVNULL,
                                                   stdout=out, stderr=err, text=True, start_new_session=True)
                    from policy_feedback import atomic_json
                    atomic_json(str(directory/'native-process.json'),{'project':c['project'],'child_pgid':process.pid})
                    mcp_lease['child_pgid'] = process.pid
                    try:
                        if reviewed:
                            lease['child_pgid'] = process.pid
                            record_child(directory, process.pid, lease)
                    finally:
                        from native_mcp import record_mcp_child
                        record_mcp_child(directory, process.pid)
                    deadline = time.monotonic() + timeout + 10
                    while process.poll() is None:
                        if pending:
                            raise KeyboardInterrupt('收到终止信号 ' + str(pending['signal']))
                        if time.monotonic() >= deadline:
                            raise subprocess.TimeoutExpired(args, timeout + 10)
                        try:
                            process.wait(timeout=.1)
                        except subprocess.TimeoutExpired:
                            pass
            finally:
                if process is not None:
                    lease['retain_hook'] = True;mcp_lease['retain_config']=True
                    stop_owned(process)
                    lease['retain_hook'] = False;mcp_lease['retain_config']=False
    try:
        raw = json.loads((directory / 'native.json').read_text())
    except json.JSONDecodeError:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    done = process.returncode == 0 and raw.get('status') == 'SUCCESS' and raw.get('conversation_id') and bool(str(raw.get('response','')).strip()) and not raw.get('denied_actions')
    lease = json.loads((directory / 'gemini-hook-lease.json').read_text()) if reviewed else {'state':'not-installed','sha256':None,'rules_unchanged':True}
    return dict(status='completed' if done else 'failed', exit_code=process.returncode,
                native_session=raw.get('conversation_id'), output=raw.get('response'), authenticated_account=account,
                native_mcp=True,denied_actions=raw.get('denied_actions',[]),mcp_config_removed=json.loads((directory/'gemini-mcp-lease.json').read_text())['state']=='removed',
                native_stream=str(directory / 'native.json'), hook_removed=lease['state'] == 'removed',
                hook_sha256=lease['sha256'], rules_unchanged=lease['rules_unchanged'])
