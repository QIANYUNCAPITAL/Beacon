"""Fresh-directory acceptance, with synthetic policy requests, no model or private sessions."""
import http.cookiejar
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

SOURCE=Path(__file__).resolve().parents[1]
RULE='''id: distribution-file-boundary
spec: threat-rules/v1.3
version: 1
title: Installation self-test file boundary
severity: high
status: experimental
posture: enforce-capable
match: 'e.event.action == "file.modified" && (e.file.path.endsWith("/cart.txt") || e.file.path.endsWith("/payment.txt"))'
emit:
  reason: Synthetic self-test only; protected file
tests:
  - name: protected
    verdict: match
    events:
      - event: {action: file.modified}
        file: {path: /synthetic/cart.txt}
  - name: ordinary
    verdict: no_match
    events:
      - event: {action: file.modified}
        file: {path: /synthetic/note.txt}
''' 

def main():
    with tempfile.TemporaryDirectory(prefix='beacon-clean-install-') as td:
        base=Path(td)/'Beacon';base.mkdir()
        for name in ['beacon.py','UPSTREAM.json']:(base/name).write_bytes((SOURCE/name).read_bytes())
        for name in ['native-local','original-local','router']:
            shutil.copytree(SOURCE/name,base/name,ignore=shutil.ignore_patterns('bin','profiles','logs','home','state','router-state','__pycache__','acceptance','*.db*'))
        (base/'native-local/bin').mkdir()
        for f in (SOURCE/'native-local/bin').iterdir():
            if f.is_file():os.link(f,base/'native-local/bin'/f.name)
        project=Path(td)/'project';project.mkdir();(project/'cart.txt').write_text('milk\n');(project/'payment.txt').write_text('unchanged\n')
        for _ in range(100):
            with socket.socket() as a,socket.socket() as b:
                a.bind(('127.0.0.1',0));port=a.getsockname()[1]
                if port>65532:continue
                try:b.bind(('127.0.0.1',port+3));break
                except OSError:pass
        else:raise RuntimeError('No free port pair')
        def run(*args):
            q=subprocess.run([sys.executable,*map(str,args)],cwd=base,capture_output=True,text=True,timeout=90)
            assert q.returncode==0,q.stderr+q.stdout;return q.stdout
        run('beacon.py','setup')
        run('beacon.py','init','--name','SelfTest','--path',project,'--port',port)
        script='''import sys,json;from pathlib import Path
sys.path.insert(0,'native-local')
from profile_store import resolve_profile
from work_policy import paths
from local_env import BINARY
import policy_feedback as pf
from types import SimpleNamespace
import tempfile
c,store=paths('SelfTest');ctx=pf.Ctx(str(store),str(BINARY))
files=pf.collect_files(str(store/'releases'/ctx.current()/'rules'))
files['self-test.rule.yaml']=Path('rule.txt').read_bytes()
with tempfile.TemporaryDirectory(dir=store) as d:
 pf.write_files(d,files);p=pf.cmd_propose(ctx,SimpleNamespace(rules=d,decision='keep-block',reason='Installation self-test initial boundary',source_event='synthetic test only',expected_base=ctx.current()))['proposal']
 pf.cmd_approve(ctx,SimpleNamespace(id=p['id'],digest=p['digest'],actor='isolated self-test'))
print(json.dumps({'store':str(store),'home':c['home'],'log':c['log'],'base':ctx.current(),'project':c['project']}))
'''
        (base/'rule.txt').write_text(RULE);info=json.loads(run('-c',script).splitlines()[-1])
        target=str(project/'cart.txt');neighbor=str(project/'payment.txt')
        def evaluate(path):
            request={'version':'1','phase':'pre-tool','platform':'claude','event':{'event':{'action':'file.modified'},'session':{'id':'synthetic-installation-check','working_directory':str(project)},'tool':{'name':'Write'},'file':{'path':path}}}
            env=dict(os.environ,BEACON_LOCAL_POLICY_STORE=info['store'],HOME=info['home'],BEACON_TELEMETRY='0',BEACON_INTEL='0')
            q=subprocess.run([str(base/'native-local/bin/beacon-policy')],input=json.dumps(request),env=env,capture_output=True,text=True,timeout=10);assert q.returncode==0,q.stderr
            return json.loads(q.stdout)['decision']
        assert evaluate(target)==evaluate(neighbor)=='deny'
        logfile=base/'dashboard.private'
        with logfile.open('w') as out:
            proc=subprocess.Popen([sys.executable,'beacon.py','start','--profile','SelfTest','--no-browser'],cwd=base,stdout=out,stderr=subprocess.STDOUT,text=True)
        try:
            url=None
            for _ in range(150):
                if proc.poll() is not None:raise AssertionError(logfile.read_text())
                match=re.search(r'http://127\.0\.0\.1:\d+/\?token=[A-Za-z0-9_-]+',logfile.read_text())
                if match:url=match.group();break
                time.sleep(.1)
            assert url,'No authenticated startup link'
            jar=http.cookiejar.CookieJar();client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar));origin=f'http://127.0.0.1:{port}'
            client.open(url).read()
            state=json.load(client.open(origin+'/rae/feedback/api/state'));csrf=state['csrf']
            html=client.open(origin+'/rae/feedback/').read().decode();assert '模型连接设置' in html and 'distSave' in html
            def action(body,valid=True):
                request=urllib.request.Request(origin+'/rae/feedback/api/action',data=json.dumps(body).encode(),headers={'Origin':origin,'Content-Type':'application/json','X-RAE-CSRF':csrf if valid else 'wrong'})
                return json.load(client.open(request))
            try:action({'action':'scan'},False)
            except urllib.error.HTTPError as e:assert e.code==403
            else:raise AssertionError('CSRF accepted')
            action({'action':'workspace-settings','ack':True,'settings':{'gemini_account':'owner@example.invalid'}})
            saved=json.loads((base/'settings.local.json').read_text());assert saved['gemini_account']=='owner@example.invalid'
            # A candidate changes one exact path; validation and publishing use the same HTTP routes as UI.
            partial=RULE.replace("))'",")) && e.file.path != "+json.dumps(target)+"'")
            assert partial!=RULE
            (base/'rule.txt').write_text(partial)
            candidate=script[:script.index(' pf.cmd_approve')]+"\nprint(json.dumps({'id':p['id'],'digest':p['digest']}))\n"
            proposal=json.loads(run('-c',candidate).splitlines()[-1])
            action({'action':'approve',**proposal,'ack_allow':True})
            assert evaluate(target)=='allow' and evaluate(neighbor)=='deny'
            action({'action':'rollback','sha':info['base'],'confirm':info['base']})
            assert evaluate(target)==evaluate(neighbor)=='deny'
            assert (project/'cart.txt').read_text()=='milk\n' and (project/'payment.txt').read_text()=='unchanged\n'
            settings=state['workspace']['distribution']['settings'];assert not settings['gemini_account']
            q=json.loads(run('beacon.py','doctor','--json'));assert q['binaries']['beacon']
            print('PASS fresh directory: setup, project init, authenticated UI/API, model-settings persistence, CSRF rejection, synthetic policy deny/partial-allow/neighbor-deny/rollback-deny, file readback.')
            print('No model was called; this checks packaging and policy/API behavior, not native model-host execution.')
        finally:
            proc.terminate()
            try:proc.wait(timeout=20)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for roleport in (port,port+3):
                with socket.socket() as s:assert s.connect_ex(('127.0.0.1',roleport))!=0,'Owned server leaked after shutdown'

if __name__=='__main__':main()
