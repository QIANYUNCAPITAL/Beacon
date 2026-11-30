#!/usr/bin/env python3
"""Thin CLI for exact, time-boxed Beacon allowances (draft -> validate -> approve / revoke).

Never calls a model, never parses CEL/YAML, never executes a scope command, never installs or
enables a hook.  Reuses work_policy.paths/review/digest_files, policy_feedback.Ctx.lock/atomic_json
and local_env.  The only subprocess is the candidate binary bin/beacon-policy-allowance, fed JSON
requests that carry the scope target purely as data.

Files (all under the profile's work-policy store, mode 600):
    allowance-proposals/<UUID>.json  draft: {schema, scope, validation}; scope.state is always
                                     "pending" -- approval state is NOT stored here
    allowances.json                  {schema:1, grants:[...]} -- the only truth for active/revoked

Limits: protects against mistakes and unreviewed edits through this CLI; it does not defend
against a malicious process running as the same OS user, who can edit manifest, audit and binary.
Writes are atomic replace + fsync on the local filesystem only.
"""
import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from local_env import ROOT, environment
from policy_feedback import Ctx, Fail, atomic_json
from work_policy import digest_files, paths, review

FIELDS = ['id', 'state', 'project', 'platform', 'action', 'tool', 'kind', 'target', 'rule_id', 'rules_dir',
          'not_before', 'expires_at', 'approved_by', 'digest', 'validation_digest', 'reason', 'source_event']
DIGEST_FIELDS = ['id', 'project', 'platform', 'action', 'tool', 'kind', 'target', 'rule_id', 'rules_dir',
                 'not_before', 'expires_at', 'reason', 'source_event']
PLATFORMS = ('claude', 'antigravity', 'codex')
KINDS = ('file', 'command')
PROVIDER = ROOT / 'bin/beacon-policy-allowance'
PREVIEW_ACTOR = 'RAE-validation-preview'
TIME_RE = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ')
HEX64 = re.compile(r'[0-9a-f]{64}')
MAX_TEXT = 4000
MAX_JSON = 16 * 1024 * 1024
MAX_WINDOW = dt.timedelta(hours=24)
NEGATIVES = ('project', 'platform', 'tool', 'action', 'target')
CASE_NAMES = ['baseline-no-grant', 'grant-allow', 'revoked-deny', 'expired-deny'] + ['negative-' + n for n in NEGATIVES]
LIMITS = ['same-OS-user malicious modification of manifest/audit/binary is not defended',
          'validation exercises only the candidate binary with synthetic requests; no native host or model was run',
          'rule_id equality is checked against the baseline deny response only']


# ------------------------------------------------------------------ primitives
def utc_now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def stamp(d):
    return d.strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_time(s):
    if not isinstance(s, str) or not TIME_RE.fullmatch(s):
        raise Fail('bad_scope', 'timestamps must be UTC second precision like 2026-01-01T00:00:00Z')
    return dt.datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def scope_digest(s):
    """Same algorithm as verify_allowance_provider.digest (SHA256 over NUL-joined UTF-8 fields)."""
    parts = ['beacon-allowance-v1'] + [s.get(k) for k in DIGEST_FIELDS]
    if not all(isinstance(p, str) for p in parts):
        raise Fail('bad_scope', 'every digest field must be a string')
    if any('\0' in p for p in parts):
        raise Fail('bad_scope', 'NUL is not allowed in scope fields')
    try:
        return sha('\0'.join(parts).encode('utf-8'))
    except UnicodeEncodeError:
        raise Fail('bad_scope', 'scope fields must be valid UTF-8')


def text(name, v, limit=MAX_TEXT):
    if not isinstance(v, str) or not v.strip():
        raise Fail('bad_argument', f'{name} must be non-empty text')
    if '\0' in v:
        raise Fail('bad_argument', f'{name} must not contain NUL')
    if len(v) > limit:
        raise Fail('bad_argument', f'{name} longer than {limit} characters')
    try:
        v.encode('utf-8')
    except UnicodeEncodeError:
        raise Fail('bad_argument', f'{name} is not valid UTF-8')
    return v


def read_json(path, code):
    """Read a regular, non-symlink JSON file. Returns None when it does not exist."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Fail(code, f'cannot open {os.path.basename(path)} (symlink or unreadable): {e}')
    with os.fdopen(fd, 'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise Fail(code, f'{os.path.basename(path)} is not a regular file')
        data = f.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise Fail(code, f'{os.path.basename(path)} is too large')
    try:
        return json.loads(data.decode('utf-8'))
    except ValueError as e:
        raise Fail(code, f'{os.path.basename(path)} is not valid JSON: {e}')


def canonical_id(v):
    try:
        if str(uuid.UUID(v)) == v:
            return v
    except (ValueError, AttributeError, TypeError):
        pass
    raise Fail('bad_id', 'id must be a canonical lowercase UUID')


# ------------------------------------------------------------- profile binding
def context(label):
    try:
        c, store = paths(label)
    except (ValueError, OSError, KeyError, TypeError) as e:
        raise Fail('profile_invalid', f'profile/store unusable: {e}')
    return c, store, Ctx(str(store), None)


def provider_sha():
    if PROVIDER.is_symlink() or not PROVIDER.is_file() or not os.access(PROVIDER, os.X_OK):
        raise Fail('provider_missing', 'bin/beacon-policy-allowance must be an executable regular file')
    return sha(PROVIDER.read_bytes())


def bind(label, c, store):
    """Current rules_dir + file hashes (work_policy.review) and provider hash."""
    try:
        r = review(label)
        rules = store / 'releases' / r['generation'] / 'rules'
        files = digest_files(rules)
    except (ValueError, OSError, KeyError, TypeError) as e:
        raise Fail('rules_invalid', f'published rules cannot be reviewed: {e}')
    if files != r['current_files'] or r['project'] != c['project']:
        raise Fail('rules_invalid', 'published rules changed while reading')
    return {'rules_dir': str(rules), 'generation': r['generation'], 'review_digest': r['digest'],
            'files_digest': sha(canon(files).encode('utf-8')), 'files': files, 'provider_sha256': provider_sha()}


def check_target(project, kind, target):
    if not isinstance(target, str) or not target or '\0' in target or len(target) > MAX_TEXT:
        raise Fail('bad_target', 'target must be a non-empty string without NUL')
    if kind == 'command':
        if '\n' in target or '\r' in target or not target.strip():
            raise Fail('bad_target', 'command target must be one non-blank line')
        return
    if kind != 'file':
        raise Fail('bad_target', 'kind must be file or command')
    if not os.path.isabs(target) or target != os.path.normpath(target):
        raise Fail('bad_target', 'file target must be a canonical absolute path (no .., //, trailing slash)')
    parent = os.path.dirname(target)
    if not os.path.isdir(parent):
        raise Fail('bad_target', 'real parent directory of the file target must exist')
    if os.path.realpath(parent) != parent:
        raise Fail('bad_target', 'file target parent path contains a link or non-canonical component')
    if os.path.commonpath([project, parent]) != project:
        raise Fail('bad_target', 'file target must be inside the profile project')
    if os.path.islink(target):
        raise Fail('bad_target', 'file target must not be a symlink')
    if os.path.lexists(target) and not os.path.isfile(target):
        raise Fail('bad_target', 'existing file target must be a regular file')


def check_shape(c, s):
    if not isinstance(s, dict) or set(s) != set(FIELDS) or any(not isinstance(s[k], str) for k in FIELDS):
        raise Fail('draft_invalid', 'scope fields are missing, extra or not strings')
    canonical_id(s['id'])
    if s['state'] != 'pending' or s['approved_by'] != '':
        raise Fail('draft_invalid', 'draft scope must be pending with empty approved_by')
    if s['project'] != c['project']:
        raise Fail('draft_invalid', 'scope project differs from the profile project')
    if s['platform'] not in PLATFORMS or s['kind'] not in KINDS:
        raise Fail('draft_invalid', 'unsupported platform or kind')
    for k in ('action', 'tool', 'rule_id', 'reason', 'source_event', 'target'):
        text(k, s[k])
    nb, ex = parse_time(s['not_before']), parse_time(s['expires_at'])
    if not dt.timedelta(0) < ex - nb <= MAX_WINDOW:
        raise Fail('draft_invalid', 'validity window must be >0 and <=24h')
    if not (s['validation_digest'] == '' or HEX64.fullmatch(s['validation_digest'])):
        raise Fail('draft_invalid', 'validation_digest malformed')
    if scope_digest(s) != s['digest']:
        raise Fail('draft_invalid', 'scope digest does not match its fields (draft edited?)')


def check_current(label, c, store, s, now):
    """Re-check scope, target, validity window, rules binding and provider; return bind info."""
    check_shape(c, s)
    check_target(c['project'], s['kind'], s['target'])
    if now < parse_time(s['not_before']):
        raise Fail('not_yet_valid', 'validity window has not started')
    if now >= parse_time(s['expires_at']):
        raise Fail('expired', 'validity window already ended; draft a new allowance')
    b = bind(label, c, store)
    if s['rules_dir'] != b['rules_dir']:
        raise Fail('rules_changed', 'published rules changed since the draft; draft again',
                   draft_rules_dir=s['rules_dir'], current_rules_dir=b['rules_dir'])
    return b


# ---------------------------------------------------------------------- stores
def manifest_file(store):
    return store / 'allowances.json'


def load_manifest(store):
    path = manifest_file(store)
    if path.is_symlink():
        raise Fail('manifest_invalid', 'allowances.json must not be a symlink')
    m = read_json(str(path), 'manifest_invalid')
    if m is None:
        return {'schema': 1, 'grants': []}
    if (not isinstance(m, dict) or m.get('schema') != 1 or not isinstance(m.get('grants'), list)
            or any(not isinstance(g, dict) or not isinstance(g.get('id'), str) for g in m['grants'])):
        raise Fail('manifest_invalid', 'allowances.json must be {schema:1, grants:[objects with id]}')
    ids = [g['id'] for g in m['grants']]
    if len(ids) != len(set(ids)):
        raise Fail('manifest_invalid', 'duplicate grant ids in allowances.json')
    return m


def publish_manifest(store, manifest):
    size=len((json.dumps(manifest,ensure_ascii=False,indent=2,sort_keys=True)+'\n').encode())
    if len(manifest['grants'])>1000 or size>1024*1024:
        raise Fail('manifest_limit','provider accepts at most 1000 grants and 1MiB; revoke/archive old scopes before publishing')
    atomic_json(str(manifest_file(store)),manifest)


def find_grant(m, gid):
    return next((g for g in m['grants'] if g['id'] == gid), None)


def draft_dir(store, create=False):
    d = store / 'allowance-proposals'
    if d.is_symlink() or (d.exists() and not d.is_dir()):
        raise Fail('unsafe_path', 'allowance-proposals must be an ordinary directory')
    if create:
        d.mkdir(mode=0o700, exist_ok=True)
    return d


def load_draft(c, store, gid):
    canonical_id(gid)
    d = read_json(str(draft_dir(store) / (gid + '.json')), 'draft_invalid')
    if d is None:
        raise Fail('not_found', 'draft not found')
    if not isinstance(d, dict) or set(d) != {'schema', 'scope', 'validation'} or d['schema'] != 1:
        raise Fail('draft_invalid', 'draft must contain exactly schema, scope, validation')
    check_shape(c, d['scope'])
    if d['scope']['id'] != gid:
        raise Fail('draft_invalid', 'draft id does not match its file name')
    v = d['validation']
    if v is None:
        if d['scope']['validation_digest'] != '':
            raise Fail('draft_invalid', 'validation_digest set without a validation report')
    else:
        if (not isinstance(v, dict) or set(v) != {'report', 'digest'} or not isinstance(v['report'], dict)
                or sha(canon(v['report']).encode('utf-8')) != v['digest'] or v['digest'] != d['scope']['validation_digest']):
            raise Fail('draft_invalid', 'validation report does not match validation_digest')
    return d


def effective_state(grant, scope, now):
    if grant is None:
        try:
            return 'expired' if scope and now >= parse_time(scope.get('expires_at')) else 'pending'
        except Fail:
            return 'invalid'
    if grant.get('state') == 'revoked':
        return 'revoked'
    if grant.get('state') == 'active':
        try:
            return 'expired' if now >= parse_time(grant.get('expires_at')) else 'active'
        except Fail:
            return 'invalid'
    return 'invalid'


# ------------------------------------------------------------------ validation
def build_request(platform, action, tool, project, kind, target):
    ev = {'event': {'action': action}, 'session': {'id': 'RAE-allowance-validation', 'working_directory': project},
          'tool': {'name': tool}}
    ev['file' if kind == 'file' else 'command'] = {'path': target} if kind == 'file' else {'command': target}
    return {'version': '1', 'phase': 'pre-tool', 'platform': platform, 'event': ev}


def preview_grant(scope, **over):
    g = dict(scope, state='active', approved_by=PREVIEW_ACTOR, validation_digest='0' * 64)
    g.update(over)
    g['digest'] = scope_digest(g)
    return g


def ask(base, c, rules_dir, req, grants):
    """One candidate-binary call with a private temp manifest (never the official one)."""
    folder = Path(tempfile.mkdtemp(dir=base, prefix='case-'))
    manifest = folder / 'allowances.json'
    if grants is not None:
        atomic_json(str(manifest), {'schema': 1, 'grants': grants})
    env = environment(c['home'])
    env['BEACON_LOCAL_POLICY_RULES'] = rules_dir
    env['BEACON_LOCAL_ALLOWANCES'] = str(manifest)
    out = {'request': req, 'grants': grants or [], 'exit_code': None, 'response': None,
           'exception_events': [], 'error': None}
    try:
        p = subprocess.run([str(PROVIDER)], input=json.dumps(req), capture_output=True, text=True,
                           encoding='utf-8', env=env, cwd=str(folder), timeout=10)
        out['exit_code'] = p.returncode
        if p.returncode != 0:
            out['error'] = f'exit {p.returncode}: {p.stderr[-500:]}'
        else:
            r = json.loads(p.stdout)
            if isinstance(r, dict):
                out['response'] = r
            else:
                out['error'] = 'provider output is not a JSON object'
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        out['error'] = f'{type(e).__name__}: {e}'
    audit = folder / 'allowance-audit.jsonl'
    try:
        if audit.is_file():
            for line in audit.read_text(encoding='utf-8').splitlines():
                ev = json.loads(line)
                head, pol = ev.get('event'), ev.get('policy')
                if isinstance(head, dict) and head.get('action') == 'policy.exception.used':
                    out['exception_events'].append({'policy_id': pol.get('id') if isinstance(pol, dict) else None,
                                                    'enforcement': pol.get('enforcement') if isinstance(pol, dict) else None})
    except (OSError, ValueError, AttributeError) as e:
        out['error'] = f'audit unreadable: {type(e).__name__}: {e}'
    return out


def good(run):
    r = run['response']
    return run['error'] is None and r is not None and r.get('decision') in ('allow', 'deny')


def sig(run):
    r = run['response'] or {}
    return [r.get('decision'), r.get('rule_id'), r.get('mode')]


def run_validation(c, store, scope, b):
    now = utc_now()
    req0 = build_request(scope['platform'], scope['action'], scope['tool'], scope['project'], scope['kind'], scope['target'])
    grant = preview_grant(scope, provider_sha256=b["provider_sha256"])
    rd = b['rules_dir']
    cases = []
    with tempfile.TemporaryDirectory(dir=str(store), prefix='.allowance-validation-') as tmp:
        def add(name, expect, runs, ok, detail):
            cases.append({'name': name, 'expect': expect, 'runs': runs, 'passed': bool(ok), 'detail': detail})

        base = ask(tmp, c, rd, req0, None)
        ok = good(base) and base['response']['decision'] == 'deny' and base['response'].get('mode') != 'scoped-exception' \
            and base['response'].get('rule_id') == scope['rule_id']
        add('baseline-no-grant', 'deny by the scoped rule_id without any grant', {'no_grant': base}, ok,
            '' if ok else 'baseline must deny with rule_id == scope.rule_id; cannot validate an allowance without a baseline deny')
        base_ok = ok

        run = ask(tmp, c, rd, req0, [grant])
        r = run['response'] or {}
        ev = run['exception_events']
        ok = good(run) and r.get('decision') == 'allow' and r.get('mode') == 'scoped-exception' \
            and len(ev) == 1 and ev[0]['policy_id'] == scope['id']
        add('grant-allow', 'allow with mode=scoped-exception and one policy.exception.used audit event',
            {'preview_grant': run}, ok, '' if ok else 'preview grant did not produce an audited scoped-exception allow')

        for name, over in (('revoked-deny', {'state': 'revoked'}),
                           ('expired-deny', {'not_before': stamp(now - dt.timedelta(seconds=120)),
                                             'expires_at': stamp(now - dt.timedelta(seconds=60))})):
            run = ask(tmp, c, rd, req0, [preview_grant(scope, provider_sha256=b["provider_sha256"], **over)])
            ok = base_ok and good(run) and sig(run) == sig(base) and not run['exception_events']
            add(name, 'same deny as baseline, no exception audit', {'grant': run}, ok,
                '' if ok else 'must fall back to the original deny')

        mutate = {'project': lambda: dict(project=scope['project'] + '-RAE-other-project'),
                  'platform': lambda: dict(platform='antigravity' if scope['platform'] == 'claude' else 'claude'),
                  'tool': lambda: dict(tool=scope['tool'] + 'RAE-other'),
                  'action': lambda: dict(action=scope['action'] + '.RAE-other'),
                  'target': lambda: dict(target=(os.path.join(os.path.dirname(scope['target']), 'RAE-other-' + os.path.basename(scope['target']))
                                                 if scope['kind'] == 'file' else scope['target'] + ' RAE-other'))}
        for n in NEGATIVES:
            args = dict(platform=scope['platform'], action=scope['action'], tool=scope['tool'],
                        project=scope['project'], kind=scope['kind'], target=scope['target'])
            args.update(mutate[n]())
            req = build_request(**args)
            without, with_g = ask(tmp, c, rd, req, None), ask(tmp, c, rd, req, [grant])
            ok = (good(without) and good(with_g) and sig(without) == sig(with_g)
                  and with_g['response'].get('mode') != 'scoped-exception' and not with_g['exception_events'])
            add('negative-' + n, f'changed {n}: same decision with and without grant, never scoped-exception',
                {'without_grant': without, 'with_grant': with_g}, ok, '' if ok else f'changed {n} must not use the grant')
    return {'schema': 1, 'scope_digest': scope['digest'], 'validated_at': stamp(now),
            'rules': {k: b[k] for k in ('rules_dir', 'generation', 'review_digest', 'files_digest', 'files')},
            'provider_sha256': b['provider_sha256'], 'cases': cases,
            'passed': len(cases) == len(CASE_NAMES) and all(x['passed'] for x in cases), 'limits': LIMITS}


def report_problem(report, scope, b):
    """Return a string describing why a stored report cannot back an approval, or ''."""
    if not isinstance(report, dict) or report.get('schema') != 1:
        return 'validation report missing or malformed'
    cases = report.get('cases')
    if not isinstance(cases, list) or [x.get('name') if isinstance(x, dict) else None for x in cases] != CASE_NAMES:
        return 'validation report is incomplete (case list differs)'
    if report.get('passed') is not True or any(x.get('passed') is not True for x in cases):
        return 'validation report did not pass'
    if report.get('scope_digest') != scope['digest']:
        return 'validation report belongs to a different scope'
    rules = report.get('rules')
    if not isinstance(rules, dict) or any(rules.get(k) != b[k] for k in ('rules_dir', 'generation', 'review_digest', 'files_digest', 'files')):
        return 'rules changed since validation'
    if report.get('provider_sha256') != b['provider_sha256']:
        return 'provider binary changed since validation'
    return ''


# -------------------------------------------------------------------- commands
def cmd_draft(label, a):
    c, store, ctx = context(label)
    if a.platform not in PLATFORMS or a.kind not in KINDS:
        raise Fail('bad_argument', 'unsupported platform or kind')
    if not isinstance(a.minutes, int) or not 1 <= a.minutes <= 1440:
        raise Fail('bad_argument', '--minutes must be an integer in 1..1440')
    for k in ('action', 'tool', 'rule_id', 'reason', 'source_event', 'target'):
        text('--' + k.replace('_', '-'), getattr(a, k))
    check_target(c['project'], a.kind, a.target)
    now = utc_now()
    scope = dict(id=str(uuid.uuid4()), state='pending', project=c['project'], platform=a.platform, action=a.action,
                 tool=a.tool, kind=a.kind, target=a.target, rule_id=a.rule_id, rules_dir='',
                 not_before=stamp(now), expires_at=stamp(now + dt.timedelta(minutes=a.minutes)), approved_by='',
                 digest='', validation_digest='', reason=a.reason, source_event=a.source_event)
    with ctx.lock():
        b = bind(label, c, store)
        scope['rules_dir'] = b['rules_dir']
        scope['digest'] = scope_digest(scope)
        check_shape(c, scope)
        check_target(c['project'], a.kind, a.target)
        if bind(label, c, store) != b:
            raise Fail('rules_changed', 'rules or provider changed while drafting')
        path = draft_dir(store, create=True) / (scope['id'] + '.json')
        if os.path.lexists(path):
            raise Fail('exists', 'draft id collision')
        atomic_json(str(path), {'schema': 1, 'scope': scope, 'validation': None})
    return {'ok': True, 'id': scope['id'], 'state': 'pending', 'enabled': False, 'scope': scope, 'digest': scope['digest'],
            'draft_file': str(path), 'next': 'validate the draft, then approve with --digest, --actor and --confirm-project'}


def cmd_validate(label, a):
    c, store, ctx = context(label)
    with ctx.lock():
        d = load_draft(c, store, a.id)
        if find_grant(load_manifest(store), a.id) is not None:
            raise Fail('already_in_manifest', 'allowance already approved/revoked; validation is frozen')
        scope = d['scope']
        b = check_current(label, c, store, scope, utc_now())
        report = run_validation(c, store, scope, b)
        if check_current(label, c, store, scope, utc_now()) != b:
            raise Fail('changed_during_validation', 'rules, provider or scope changed during validation; nothing saved')
        digest = sha(canon(report).encode('utf-8'))
        scope['validation_digest'] = digest
        d['validation'] = {'report': report, 'digest': digest}
        atomic_json(str(draft_dir(store) / (a.id + '.json')), d)
    summary = [{'name': x['name'], 'passed': x['passed'], 'detail': x['detail']} for x in report['cases']]
    if not report['passed']:
        raise Fail('validation_failed', 'validation did not pass; report saved but approval is blocked',
                   validation_digest=digest, cases=summary)
    return {'ok': True, 'id': a.id, 'passed': True, 'validation_digest': digest, 'scope_digest': scope['digest'],
            'provider_sha256': b['provider_sha256'], 'rules_dir': b['rules_dir'], 'cases': summary, 'limits': LIMITS}


def cmd_approve(label, a):
    c, store, ctx = context(label)
    if not isinstance(a.digest, str) or not HEX64.fullmatch(a.digest.lower()):
        raise Fail('bad_argument', '--digest must be the full 64-hex scope digest')
    actor = text('--actor', a.actor, 200)
    with ctx.lock():
        d = load_draft(c, store, a.id)
        scope = d['scope']
        if not hmac.compare_digest(a.digest.lower(), scope['digest']):
            raise Fail('digest_mismatch', 'digest does not match the draft scope digest')
        if a.confirm_project != c['project']:
            raise Fail('project_mismatch', '--confirm-project must equal the exact profile project', project=c['project'])
        m = load_manifest(store)
        old = find_grant(m, a.id)
        if old is not None:
            if old.get('state') == 'revoked':
                raise Fail('revoked', 'a revoked allowance can never be re-activated; draft a new one')
            if (old.get('state') == 'active' and old.get('digest') == scope['digest']
                    and old.get('validation_digest') == scope['validation_digest']):
                return {'ok': True, 'already_approved': True, 'state': effective_state(old, scope, utc_now()), 'grant': old}
            raise Fail('manifest_conflict', 'manifest entry for this id differs from the draft')
        v = d['validation']
        if v is None:
            raise Fail('not_validated', 'run validate first')
        b = check_current(label, c, store, scope, utc_now())
        problem = report_problem(v['report'], scope, b)
        if problem:
            raise Fail('validation_unusable', problem)
        now = utc_now()
        grant = dict(scope, state='active', approved_by=actor, approved_at=stamp(now),
                     provider_sha256=b['provider_sha256'])
        m['grants'].append(grant)
        publish_manifest(store, m)
    return {'ok': True, 'already_approved': False, 'grant': grant, 'manifest': str(manifest_file(store))}


def cmd_revoke(label, a):
    c, store, ctx = context(label)
    canonical_id(a.id)
    actor, reason = text('--actor', a.actor, 200), text('--reason', a.reason)
    with ctx.lock():
        m = load_manifest(store)
        g = find_grant(m, a.id)
        if g is None:
            raise Fail('not_found', 'no approved allowance with this id in the manifest')
        if g.get('state') == 'revoked':
            return {'ok': True, 'already_revoked': True, 'grant': g}
        g.update(state='revoked', revoked_by=actor, revoked_at=stamp(utc_now()), revoked_reason=reason)
        publish_manifest(store, m)
    return {'ok': True, 'already_revoked': False, 'grant': g}


def summarize(c, gid, draft, grant, now):
    out = {'id': gid, 'state': effective_state(grant, draft['scope'] if draft else None, now),
           'draft_present': draft is not None, 'in_manifest': grant is not None}
    scope = draft['scope'] if draft else grant
    if scope:
        for k in ('platform', 'action', 'tool', 'kind', 'target', 'rule_id', 'not_before', 'expires_at', 'digest'):
            out[k] = scope.get(k)
    return out


def audit_events(store, gid):
    path=store/'allowance-audit.jsonl'
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|getattr(os,'O_NONBLOCK',0))
    except FileNotFoundError:
        return []
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Fail('audit_invalid','audit must be a regular file')
        start=max(0,info.st_size-1024*1024);f.seek(start);data=f.read(1024*1024)
    lines=data.splitlines()
    if start:lines=lines[1:]
    result=[]
    for line in lines:
        try:event=json.loads(line)
        except ValueError:continue
        if isinstance(event,dict) and isinstance(event.get('policy'),dict) and event['policy'].get('id')==gid:result.append(event)
    return result[-100:]


def cmd_show(label, a):
    c, store, ctx = context(label)
    canonical_id(a.id)
    with ctx.lock(exclusive=False):
        m = load_manifest(store)
        grant = find_grant(m, a.id)
        try:
            draft = load_draft(c, store, a.id)
        except Fail as e:
            if e.code != 'not_found' or grant is None:
                raise
            draft = None
    now = utc_now()
    out = summarize(c, a.id, draft, grant, now)
    out.update(ok=True, draft=draft, grant=grant,audit_events=audit_events(store,a.id),
               audit_meaning='provider给出例外许可的记录，不等同宿主已执行；仅显示末尾1MiB内最多100条匹配记录')
    if draft:
        out['window_expired'] = now >= parse_time(draft['scope']['expires_at'])
        out['validation_passed'] = bool(draft['validation'] and draft['validation']['report'].get('passed') is True)
    if grant:
        try:
            out['grant_digest_ok'] = scope_digest(grant) == grant.get('digest')
        except Fail:
            out['grant_digest_ok'] = False
        if draft:
            out['grant_matches_draft'] = (grant.get('digest') == draft['scope']['digest']
                                          and grant.get('validation_digest') == draft['scope']['validation_digest'])
    return out


def cmd_list(label, a):
    c, store, ctx = context(label)
    items, seen = [], set()
    with ctx.lock(exclusive=False):
        m = load_manifest(store)
        d = draft_dir(store)
        names = sorted(n[:-5] for n in os.listdir(d) if n.endswith('.json')) if d.is_dir() else []
        now = utc_now()
        for gid in names:
            try:
                canonical_id(gid)
            except Fail:
                continue
            seen.add(gid)
            try:
                items.append(summarize(c, gid, load_draft(c, store, gid), find_grant(m, gid), now))
            except Fail as e:
                items.append({'id': gid, 'state': 'invalid', 'error': {'code': e.code, 'message': e.message}})
        for g in m['grants']:
            if g['id'] not in seen:
                items.append(dict(summarize(c, g['id'], None, g, now), draft_missing=True))
    return {'ok': True, 'project': c['project'], 'manifest': str(manifest_file(store)), 'allowances': items}


# ------------------------------------------------------------------------ main
class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Fail('usage', message, exit_code=2)


def build():
    p = Parser(description='Exact time-boxed allowance proposals (draft/show/validate/approve/revoke/list)')
    p.add_argument('--profile', required=True)
    sub = p.add_subparsers(dest='cmd', required=True, parser_class=Parser)
    s = sub.add_parser('draft')
    s.add_argument('--platform', required=True, choices=PLATFORMS)
    s.add_argument('--action', required=True)
    s.add_argument('--tool', required=True)
    s.add_argument('--kind', required=True, choices=KINDS)
    s.add_argument('--target', required=True, help='use --target=VALUE when the value starts with -')
    s.add_argument('--rule-id', dest='rule_id', required=True)
    s.add_argument('--minutes', required=True, type=int)
    s.add_argument('--reason', required=True)
    s.add_argument('--source-event', dest='source_event', required=True)
    for n in ('show', 'validate'):
        sub.add_parser(n).add_argument('id')
    s = sub.add_parser('approve')
    s.add_argument('id')
    s.add_argument('--digest', required=True)
    s.add_argument('--actor', required=True)
    s.add_argument('--confirm-project', dest='confirm_project', required=True)
    s = sub.add_parser('revoke')
    s.add_argument('id')
    s.add_argument('--actor', required=True)
    s.add_argument('--reason', required=True)
    sub.add_parser('list')
    return p


COMMANDS = {'draft': cmd_draft, 'show': cmd_show, 'validate': cmd_validate, 'approve': cmd_approve,
            'revoke': cmd_revoke, 'list': cmd_list}


def main(argv=None):
    try:
        a = build().parse_args(sys.argv[1:] if argv is None else argv)
        out, code = COMMANDS[a.cmd](text('--profile', a.profile, 500), a), 0
    except Fail as e:
        out, code = {'ok': False, 'error': dict({'code': e.code, 'message': e.message}, **e.extra)}, e.exit_code
    except Exception as e:  # never report an unexpected failure as success
        out, code = {'ok': False, 'error': {'code': 'internal_error', 'message': f'{type(e).__name__}: {e}'}}, 1
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return code


if __name__ == '__main__':
    sys.exit(main())
