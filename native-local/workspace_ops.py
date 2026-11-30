"""Authenticated UI adapters over existing project, run and allowance commands."""
import json
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import uuid
from types import SimpleNamespace
from local_env import ROOT
import profile_store as profiles
from policy_feedback import atomic_json

class Workspace:
    def __init__(self):
        self.lock=threading.Lock();self.jobs={}
        from capture_control import Capture
        self.capture=Capture()
        self.recovered=[]
        for meta in profiles.profiles():
            base=profiles.STORE/profiles.identity(meta['path'])
            for path in (base/'ui-jobs').glob('*/state.json'):
                if path.is_symlink():continue
                try:
                    row=json.loads(path.read_text());receipt=base/'runs'/str(uuid.UUID(row['id']))/'receipt.json'
                    if receipt.is_file() and not receipt.is_symlink():
                        r=json.loads(receipt.read_text());row['receipt']=r
                        row['state']=r['status'] if r['status'] not in ('running','preparing','submitting') else 'needs-inspection'
                    elif row.get('state')=='running':row['state']='needs-inspection'
                    from task_recovery import pending_config
                    if pending_config(receipt.parent):row['state']='needs-inspection'
                    self.recovered.append(row)
                except (ValueError,OSError,KeyError):continue

    def state(self):
        with self.lock:
            jobs=list(self.recovered)
            for job in self.jobs.values():
                p=job['process'];row=dict(job['record']);row['exit_code']=p.poll()
                row['state']='running' if p.poll() is None else 'completed' if p.returncode==0 else 'failed'
                config=profiles.resolve_profile(row['profile'],False);receipt=Path(config['home']).parent/'runs'/row['id']/'receipt.json'
                if receipt.is_file() and not receipt.is_symlink():
                    try:
                        r=json.loads(receipt.read_text())
                        if r.get('project')==config['project'] and r.get('run_id')==row['id']:
                            row['receipt']=r
                            if p.poll() is not None:row['state']=r['status']
                    except (OSError,ValueError):row['state']='needs-inspection'
                from task_recovery import pending_config
                if p.poll() is not None and pending_config(receipt.parent):row['state']='needs-inspection'
                if p.poll() is not None:atomic_json(str(job['path']/'state.json'),row)
                jobs.append(row)
            for row in jobs:
                try:
                    config=profiles.resolve_profile(row['profile'],False)
                    taskfile=Path(config['home']).parent/'ui-jobs'/str(uuid.UUID(row['id']))/'input.txt'
                    if taskfile.is_file() and not taskfile.is_symlink():row['task']=taskfile.read_text()[:10000]
                except (OSError,ValueError,KeyError):pass
            metas=profiles.profiles();drafts=[]
            for meta in metas:
                folder=profiles.STORE/profiles.identity(meta['path'])/'work-policy/drafts'
                for path in folder.glob('*/draft.json'):
                    if path.is_symlink() or path.parent.is_symlink():continue
                    try:
                        d=json.loads(path.read_text());drafts.append(dict(profile=meta['label'],**{k:d.get(k) for k in ('id','status','provider','job_id','proposal_id')}))
                    except (OSError,ValueError):continue
            runs=[]
            for meta in metas:
                base=profiles.STORE/profiles.identity(meta['path'])
                for path in (base/'runs').glob('*/receipt.json'):
                    if path.is_symlink() or path.parent.is_symlink():continue
                    try:
                        r=json.loads(path.read_text())
                        if r.get('project')==meta['path'] and r.get('profile')==meta['label']:
                            runs.append({k:r.get(k) for k in ('run_id','profile','provider','model','status','native_session')})
                    except (OSError,ValueError):continue
            return {'distribution':__import__('distribution_config').readiness(),'profiles':metas,'jobs':jobs,'model_drafts':drafts,'runs':runs,'capture':{m['label']:self.capture.status(m['label']) for m in metas}}

    def action(self,data):
        action=data['action'];label=data.get('profile')
        if action=='workspace-settings':
            if data.get('ack') is not True:raise ValueError('须确认更新本机模型设置')
            from distribution_config import save
            return dict(ok=True,settings=save(data.get('settings',{})))
        if action=='workspace-register':
            return dict(ok=True,profile=profiles.register(data['label'],data['path'],int(data['frontend']),int(data['backend'])))
        c=profiles.resolve_profile(label,False)
        if action=='workspace-capture':
            if type(data.get('enabled')) is not bool:raise ValueError('enabled须为布尔值')
            if data['enabled'] and data.get('ack') is not True:raise ValueError('须确认只记录所选项目')
            return dict(ok=True,capture=self.capture.start(label) if data['enabled'] else self.capture.stop(label))
        if action=='workspace-recover':
            if data.get('ack') is not True:raise ValueError('恢复须明确确认，不会重试模型')
            from task_recovery import recover
            result=recover(c,data['id'])
            for row in self.recovered:
                if row['id']==data['id'] and row['profile']==label:row.update(state=result['receipt']['status'],receipt=result['receipt'])
            return result
        if action=='workspace-toggle':
            if type(data.get('enabled')) is not bool:raise ValueError('enabled必须为布尔值')
            meta=profiles.set_enabled(label,data['enabled'],data.get('confirm_project'))
            if not data['enabled']:self.capture.stop(label,persist=False)
            return dict(ok=True,profile=meta)
        if action=='workspace-review':
            from work_policy import prepare
            return dict(ok=True,review=prepare(label))
        if action in ('workspace-model-draft','workspace-model-collect'):
            profiles.resolve_profile(label)
            import feedback_draft as fd
            from policy_feedback import Ctx
            from local_env import BINARY
            ctx=Ctx(str(Path(c['home']).parent/'work-policy'),str(BINARY))
            if action=='workspace-model-collect':return fd.cmd_collect(ctx,SimpleNamespace(draft_id=str(uuid.UUID(data['id']))))
            if data.get('ack') is not True or data.get('confirm_project')!=c['project']:raise ValueError('模型起草须确认本项目及订阅调用')
            if data.get('provider') not in ('claude','gemini') or data.get('decision') not in ('keep-block','allow-branch','allow-class'):raise ValueError('厂商或反馈类别无效')
            if any(not isinstance(data.get(k),str) or not 1<=len(data[k])<=4000 for k in ('reason','source_event')):raise ValueError('理由与来源须为1–4000字符')
            return fd.cmd_start(ctx,SimpleNamespace(provider=data['provider'],model=__import__('distribution_config').load()['models'][data['provider']],decision=data['decision'],reason=data['reason'],source_event=data['source_event'],context_file=None,workspace=c['project']))
        if action=='workspace-run':
            if data.get('ack') is not True:raise ValueError('须明确确认启动本项目原生订阅模型')
            if data.get('confirm_project')!=c['project']:raise ValueError('准确项目确认不匹配')
            if data.get('provider') not in ('claude','codex','gemini') or data.get('mode') not in ('observe','enforce','strict') or data.get('access') not in ('read','edit'):raise ValueError('模型、规则模式或访问模式无效')
            task=data.get('task')
            if not isinstance(task,str) or not task.strip() or len(task)>10000:raise ValueError('任务须为1–10000字符')
            profiles.resolve_profile(label)
            if data.get('allowances') is True and data['mode']=='observe':raise ValueError('例外须与enforce或strict一起启用')
            from work_policy import review
            args=[sys.executable,str(ROOT/'run_entry.py'),'run','--profile',label,'--provider',data['provider'],'--access',data['access'],'--policy-mode',data['mode'],'--timeout','600']
            if data.get('source_run'):args+=['--from-run',str(uuid.UUID(data['source_run']))]
            args+=['--allowances','on' if data.get('allowances') is True else 'off']
            if data['mode']!='observe':
                reviewed=review(label)
                if data.get('digest')!=reviewed['digest']:raise ValueError('须先审阅并提交当前完整规则摘要')
                args+=['--policy-digest',reviewed['digest'],'--confirm-policy-project',c['project']]
            with self.lock:
                if not isinstance(data.get('request_id'),str):raise ValueError('request_id须为UUID字符串')
                jid=str(uuid.UUID(data['request_id']))
                request_digest=hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
                if jid in self.jobs:
                    existing=self.jobs[jid]['record']
                    if existing.get('request_digest')!=request_digest:raise ValueError('同一请求号内容已变化，拒绝重放')
                    return dict(ok=True,job=existing,duplicate=True)
                old=next((x for x in self.recovered if x.get('id')==jid),None)
                if old:
                    if old.get('request_digest')!=request_digest:raise ValueError('历史请求号内容不同，拒绝重放')
                    return dict(ok=True,job=old,duplicate=True)
                from task_recovery import pending_config
                if any(pending_config(p.parent) for p in (Path(c['home']).parent/'runs').glob('*/receipt.json')):raise ValueError('本项目有未清理的临时配置；先检查并恢复中断记录')
                if any(x['process'].poll() is None for x in self.jobs.values()) or any(x.get('state')=='needs-inspection' and x['profile']==label for x in self.recovered):raise ValueError('已有页面任务运行；先等待结束或停止')
                base=Path(c['home']).parent;path=base/'ui-jobs'/jid
                path.mkdir(parents=True,mode=0o700)
                args+=['--request-id',jid]
                taskfile=path/'input.txt';taskfile.write_text(task);taskfile.chmod(0o600)
                with taskfile.open() as inp,(path/'stdout').open('w') as out,(path/'stderr').open('w') as err:
                    os.chmod(out.name,0o600);os.chmod(err.name,0o600)
                    p=subprocess.Popen(args,cwd=ROOT,stdin=inp,stdout=out,stderr=err,text=True,start_new_session=True)
                record={'id':jid,'request_digest':request_digest,'profile':label,'provider':data['provider'],'mode':data['mode'],'state':'running'}
                self.jobs[jid]={'process':p,'path':path,'record':record};atomic_json(str(path/'state.json'),record)
                return dict(ok=True,job=record)
        if action=='workspace-stop':
            with self.lock:
                job=self.jobs.get(str(uuid.UUID(data['id'])))
                if not job or job['record']['profile']!=label:raise ValueError('不是此页面持有的本项目任务')
                if job['process'].poll() is None:job['process'].send_signal(signal.SIGTERM)
                return dict(ok=True,state='stop-requested')
        if action.startswith('workspace-allowance-'):
            import allowances as al
            actor='本机页面:'+__import__('getpass').getuser()
            if action=='workspace-allowance-draft':
                fields=['platform','tool','target','rule_id','reason','source_event','minutes']
                if any(not isinstance(data.get(k),str) or not data[k].strip() for k in fields):raise ValueError('草稿字段必须非空')
                a=SimpleNamespace(platform=data['platform'],action=data.get('event_action'),tool=data['tool'],kind='file',target=data['target'],rule_id=data['rule_id'],minutes=int(data['minutes']),reason=data['reason'],source_event=data['source_event'])
                return al.cmd_draft(label,a)
            gid=str(uuid.UUID(data['id']))
            if action=='workspace-allowance-validate':
                result=al.cmd_validate(label,SimpleNamespace(id=gid))
                shown=al.cmd_show(label,SimpleNamespace(id=gid));scope=shown['draft']['scope']
                if scope['digest']!=result['scope_digest']:raise ValueError('验证后范围已变化，请重新核对')
                return dict(result,scope=scope)

            if action=='workspace-allowance-approve':
                if data.get('ack') is not True:raise ValueError('须明确确认批准这一例外')
                profiles.resolve_profile(label)
                return al.cmd_approve(label,SimpleNamespace(id=gid,digest=data['digest'],actor=actor,confirm_project=data['confirm_project']))
        raise ValueError('未知工作台操作')

    def close(self):
        self.capture.close()
        with self.lock:owned=[x['process'] for x in self.jobs.values() if x['process'].poll() is None]
        for p in owned:p.send_signal(signal.SIGTERM)
        for p in owned:
            try:p.wait(timeout=15)
            except subprocess.TimeoutExpired:pass # Preserve needs-inspection; never kill an unverified PID or orphan host.
