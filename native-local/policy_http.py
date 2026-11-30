"""Authenticated local review UI; existing policy_feedback owns every transition."""
import getpass
import hmac
import http.client
import json
from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace
from urllib.parse import urlsplit, parse_qs

import policy_feedback as pf
from auto_feedback import scan
from local_env import ROOT, BINARY
from profile_store import resolve_profile
from work_policy import paths


class Service:
    def __init__(self, config):
        self.config = config
        _, self.store = paths(config['label'])
        self.ctx = pf.Ctx(str(self.store), str(BINARY))
        self.csrf = secrets.token_urlsafe(32)
        self.scan_status = {'state': 'not-started'}
        from workspace_ops import Workspace
        self.workspace=Workspace()

    def enabled(self):
        latest = resolve_profile(self.config['label'])
        if latest['project'] != self.config['project']:
            raise ValueError('项目身份已变化')

    def intake(self):
        self.enabled()
        try:
            result = scan(self.config, self.store)
            self.scan_status = result
            return result
        except (OSError, ValueError, pf.Fail) as e:
            self.scan_status = {'ok': False, 'error': str(e)}
            raise

    def state(self):
        proposals = pf.cmd_list(self.ctx, None)
        from policy_explain import explain,events_for,RULES
        events=events_for(self.config)
        baselines={}
        for proposal in proposals['proposals']:
            base=proposal['base']
            if base not in baselines:baselines[base]=pf.hashes(pf.collect_files(str(self.store/'releases'/base/'rules')))
            before=baselines[base];after=proposal.get('files',{})
            changes={'added':sorted(set(after)-set(before)),'removed':sorted(set(before)-set(after)),
                     'modified':sorted(k for k in set(before)&set(after) if before[k]!=after[k])}
            proposal['explanation']=explain(proposal,self.config,events,changes)

        history = pf.cmd_history(self.ctx, None)
        for index,item in enumerate(history['history']):
            review=item.get('review') or {}
            if review.get('type')=='approve':
                detail=explain(review,self.config,events)
                item['summary']=detail['title']+'；'+detail['effect']
            elif review.get('type')=='rollback':item['summary']='恢复到一个较早的规则集；不回滚项目文件，也不终止已启动的模型任务。'
            else:item['summary']='建立规则库或其他规则版本记录；具体来源保留在审计详情中。'
            previous=history['history'][index+1].get('review') if index+1<len(history['history']) else None
            before=(previous or {}).get('files');after=review.get('files')
            if isinstance(before,dict) and isinstance(after,dict):
                added=set(after)-set(before);removed=set(before)-set(after);modified={k for k in set(before)&set(after) if before[k]!=after[k]}
                item['change_summary']='与前一版本相比：新增 '+str(len(added))+'、删除 '+str(len(removed))+'、修改 '+str(len(modified))+' 个规则文件。'
        import allowances
        try:
            allowance_state=allowances.cmd_list(self.config['label'],None)
        except (OSError,ValueError,pf.Fail) as error:
            allowance_state={'ok':False,'error':str(error)}
        return dict(ok=True, rule_descriptions=RULES, profile=self.config['label'], workspace=self.workspace.state(), allowances=allowance_state, current=proposals['current'],
                    proposals=proposals['proposals'], history=history['history'],
                    scan_status=self.scan_status, csrf=self.csrf)

    def review(self, proposal_id):
        result=pf.cmd_review(self.ctx,SimpleNamespace(id=proposal_id))
        from policy_explain import explain,events_for
        metadata=dict(result["metadata"],base_is_current=result["base_is_current"])
        result["explanation"]=explain(metadata,self.config,events_for(self.config),result["changes"])
        return result

    def action(self, data):
        action = data.get('action')
        if isinstance(action,str) and action.startswith('workspace-'):return self.workspace.action(data)
        self.enabled()
        required = {'approve': ['id','digest'], 'reject': ['id'], 'rollback': ['sha','confirm'],
                    'propose': ['source_id','base','decision','reason'], 'scan': [], 'revoke-allowance':['id','reason']}
        if not isinstance(action, str) or action not in required:
            raise ValueError('未知操作')
        for field in required[action]:
            if not isinstance(data.get(field), str) or not data[field].strip() or len(data[field]) > 4000:
                raise ValueError('字段 '+field+' 必须为非空字符串且不超过4000字符')
        actor = '本机工作台:' + getpass.getuser()
        if action == 'revoke-allowance':
            import allowances
            return allowances.cmd_revoke(self.config['label'],SimpleNamespace(id=data['id'],actor=actor,reason=data['reason']))
        if action == 'scan':
            return self.intake()
        if action == 'approve':
            reviewed = pf.cmd_review(self.ctx, SimpleNamespace(id=data['id']))
            if (reviewed['metadata']['decision'].startswith('allow-') or any(reviewed['changes'].values())) and data.get('ack_allow') is not True:
                raise ValueError('规则变更必须明确确认实际影响和适用范围')
            return pf.cmd_approve(self.ctx, SimpleNamespace(id=data['id'], digest=data['digest'], actor=actor))
        if action == 'reject':
            return pf.cmd_reject(self.ctx, SimpleNamespace(id=data['id'], actor=actor))
        if action == 'rollback':
            if not pf.SHA_RE.fullmatch(data['sha']):
                raise ValueError('回滚必须提供完整版本SHA')
            return pf.cmd_rollback(self.ctx, SimpleNamespace(sha=data['sha'], confirm=data['confirm'], actor=actor))
        if action == 'propose':
            if data.get('decision') not in ['allow-branch', 'allow-class']:
                raise ValueError('此入口只起草明确的放行候选，不直接发布')
            source = pf.cmd_review(self.ctx, SimpleNamespace(id=data['source_id']))['metadata']['source_event']
            base = self.ctx.current()
            if data.get('base') != base:
                raise ValueError('生效版本已变化，请刷新后重新核对候选')
            changes = data.get('files')
            if not isinstance(changes, dict) or not 1 <= len(changes) <= 100:
                raise ValueError('候选必须是1–100个YAML文件映射')
            files = pf.collect_files(str(self.store / 'releases' / base / 'rules'))
            for name, content in changes.items():
                if (not isinstance(name, str) or name.startswith(('/', '.')) or '\\' in name
                        or any(x in ('', '.', '..') for x in name.split('/')) or not name.endswith(pf.EXTS)
                        or not isinstance(content, str)):
                    raise ValueError('候选文件须为规范相对YAML路径和完整文本')
                files[name] = content.encode()
            with tempfile.TemporaryDirectory(prefix='.ui-candidate-', dir=self.store) as temp:
                pf.write_files(temp, files)
                return pf.cmd_propose(self.ctx, SimpleNamespace(rules=temp, decision=data['decision'],
                    reason=data['reason'], source_event=source, expected_base=base))
        raise ValueError('未知操作')


def make_handler(base_proxy, config, backend):
    service = Service(config)
    port = config['dashboard_port']
    hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}

    class Handler(base_proxy):
        policy_service = service

        def reply(self, status, value, mime='application/json; charset=utf-8'):
            body = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            for key, val in [('Content-Type', mime), ('Content-Length', str(len(body))),
                             ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
                             ('Referrer-Policy', 'no-referrer'), ('X-Frame-Options', 'DENY')]:
                self.send_header(key, val)
            self.end_headers()
            self.wfile.write(body)

        def gate(self):
            if self.headers.get('Host') not in hosts:
                self.reply(403, {'ok': False, 'error': 'Host不符合本机工作台地址'})
                return False
            conn = http.client.HTTPConnection('127.0.0.1', backend, timeout=10)
            try:
                conn.request('GET', '/favicon.svg', headers={'Cookie': self.headers.get('Cookie', '')})
                response = conn.getresponse(); response.read()
                if response.status != 200:
                    self.reply(401, {'ok': False, 'error': '请先打开原版工作台本次启动链接完成认证'})
                    return False
            finally:
                conn.close()
            return True

        def do_GET(self):
            url = urlsplit(self.path)
            if not url.path.startswith('/rae/feedback'):
                return super().do_GET()
            try:
                if not self.gate():
                    return
                if url.path.rstrip('/') == '/rae/feedback':
                    return self.reply(200, (ROOT / 'policy_review.html').read_bytes(), 'text/html; charset=utf-8')
                if url.path == '/rae/feedback/api/state':
                    return self.reply(200, service.state())
                if url.path == '/rae/feedback/api/allowance':
                    import allowances
                    params=parse_qs(url.query)
                    return self.reply(200,allowances.cmd_show(config['label'],SimpleNamespace(id=params['id'][0])))
                if url.path == '/rae/feedback/api/review':
                    params = parse_qs(url.query)
                    return self.reply(200, service.review(params['id'][0]))
                return self.reply(404, {'ok': False, 'error': '入口不存在'})
            except (OSError, ValueError, KeyError, TypeError, pf.Fail, http.client.HTTPException) as e:
                return self.reply(400, {'ok': False, 'error': getattr(e, 'code', type(e).__name__), 'message': str(e), 'details': getattr(e, 'extra', {})})

        def do_POST(self):
            try:
                if urlsplit(self.path).path != '/rae/feedback/api/action':
                    return self.reply(404, {'ok': False, 'error': '入口不存在'})
                if not self.gate():
                    return
                origin = 'http://' + self.headers['Host']
                if (self.headers.get('Origin') != origin or self.headers.get('Content-Type', '').split(';')[0] != 'application/json'
                        or not hmac.compare_digest(self.headers.get('X-RAE-CSRF', ''), service.csrf)):
                    return self.reply(403, {'ok': False, 'error': '同源校验或CSRF令牌不匹配'})
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 1024 * 1024:
                    raise ValueError('请求体必须为1字节至1MiB')
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError('请求须为JSON对象')
                return self.reply(200, service.action(data))
            except (OSError, ValueError, KeyError, TypeError, pf.Fail, http.client.HTTPException) as e:
                return self.reply(400, {'ok': False, 'error': getattr(e, 'code', type(e).__name__), 'message': str(e), 'details': getattr(e, 'extra', {})})

    return Handler
