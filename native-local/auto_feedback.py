"""Turn original Beacon deny events into unchanged, pending review proposals."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import uuid

import policy_feedback as pf
from local_env import BINARY
from profile_store import resolve_profile
from work_policy import paths


def scan(c, store, limit=20):
    if not 1 <= limit <= 100:
        raise ValueError('单批提案数量必须为1–100')
    store = Path(store)
    ctx = pf.Ctx(str(store), str(BINARY))
    ctx.current()  # Do not initialize, publish, or enable a project as a scan side effect.
    intake = store / 'intake'
    if intake.is_symlink():
        raise ValueError('事件收件目录不能是符号链接')
    intake.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(intake / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    result = dict(ok=True, created=[], deduplicated=0, malformed=0, skipped=0, partial=0, backlog=0, busy=False)
    with os.fdopen(fd, 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(result, busy=True)
        try:
            log_fd = os.open(c['log'], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return result
        with os.fdopen(log_fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 20 * 1024 * 1024:
                raise ValueError('只扫描普通且不超过20MiB的原版当前日志；请检查原版轮转状态')
            # Snapshot the current bounded file, so concurrent append cannot grow this scan forever.
            data = stream.read(info.st_size)
        lines = data.splitlines(keepends=True)
        for raw in lines:
            if not raw.endswith(b'\n'):
                result['partial'] += 1
                continue
            try:
                event = json.loads(raw)
                if not isinstance(event, dict):
                    raise ValueError('not an event object')
                session, policy, identity = event.get('session', {}), event.get('policy', {}), event.get('event', {})
                if not all(isinstance(x, dict) for x in [session, policy, identity]):
                    raise ValueError('invalid event envelope')
                eid = identity.get('id')
                if (policy.get('decision') != 'deny' or not isinstance(eid, str) or not eid
                        or session.get('working_directory') != c['project'] or not policy.get('id')):
                    result['skipped'] += 1
                    continue
                key = hashlib.sha256((c['project'] + '\0' + eid).encode()).hexdigest()
                pid = str(uuid.uuid5(uuid.NAMESPACE_URL, 'beacon-proposal:' + key))
                source = dict(kind='beacon-runtime-deny', project=c['project'], event_id=eid,
                              session_id=session.get('id'), rule_id=policy['id'], timestamp=event.get('timestamp'),
                              action=identity.get('action'), file=event.get('file', {}).get('path'),
                              record_sha256=hashlib.sha256(json.dumps(event,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())
                source_text = json.dumps(source, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
                reason = '规则「' + str(policy['id'])[:120] + '」产生拒绝事件，待人工确认是否维持拦截；本提案不修改规则。'
                if len(source_text) > pf.MAX_TEXT:
                    raise ValueError('source metadata too long')
                args = SimpleNamespace(decision='keep-block', reason=reason, source_event=source_text,
                                       idempotency_key=key, require_unchanged=True, expected_base=None)
                proposal_path = Path(ctx.pdir(pid)) / 'proposal.json'
                if proposal_path.exists():
                    # cmd_propose performs the authoritative key/request check under the store lock.
                    args.rules = str(store / 'releases' / ctx.current() / 'rules')
                elif len(result['created']) >= limit:
                    result['backlog'] += 1
                    continue
                else:
                    args.expected_base = ctx.current()
                    args.rules = str(store / 'releases' / args.expected_base / 'rules')
                response = pf.cmd_propose(ctx, args)
                if response.get('deduplicated'):
                    result['deduplicated'] += 1
                else:
                    result['created'].append(response['proposal']['id'])
            except (ValueError, TypeError, AttributeError, UnicodeError):
                result['malformed'] += 1
            # Store/lint failures are not malformed source lines. Preserve and surface them.
        pf.atomic_json(str(intake / 'last-scan.json'), result)
    return result


def main():
    p = argparse.ArgumentParser(description='原版拒绝事件自动生成未修改规则的待审提案；不调用模型、不发布')
    p.add_argument('--profile', required=True)
    p.add_argument('--limit', type=int, default=20)
    a = p.parse_args()
    try:
        c = resolve_profile(a.profile)
        _, store = paths(a.profile)
        print(json.dumps(scan(c, store, a.limit), ensure_ascii=False, indent=2))
    except (OSError, ValueError, pf.Fail) as e:
        p.exit(1, str(e) + '\n')


if __name__ == '__main__':
    main()
