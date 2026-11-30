"""Own the original project collectors while the local app is open; no OS service."""
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import profile_store as profiles
import profile_runtime as runtime
from local_env import ROOT

ROLES=('claude','codex','gemini')

class Capture:
    def __init__(self):
        self.lock=threading.RLock();self.children={};self.errors={}
        for meta in profiles.profiles():
            if meta.get('auto_capture') and meta['enabled']:
                try:self.start(meta['label'],persist=False)
                except (OSError,ValueError) as e:self.errors[meta['label']]=str(e)

    def preference(self,label,on):
        with profiles.locked():
            meta=profiles.find(label);meta['auto_capture']=on;profiles.write(meta)

    def start(self,label,persist=True):
        c=profiles.resolve_profile(label)
        if str(profiles.canonical(c['project']))!=c['project']:raise ValueError('项目路径已变化，不能采集')
        with self.lock:
            for role in ROLES:
                key=(label,role);old=self.children.get(key)
                if old is not None and old.poll() is None:continue
                if runtime.lease_held(c,role):continue # existing owner's lease, never duplicate it
                folder=Path(c['home']).parent/'capture';folder.mkdir(mode=0o700,parents=True,exist_ok=True)
                with (folder/(role+'.log')).open('a') as out:
                    os.chmod(out.name,0o600)
                    p=subprocess.Popen([sys.executable,str(ROOT/'launch.py'),'watch-'+role,'--profile',label],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
                self.children[key]=p
            if persist:self.preference(label,True)
            self.errors.pop(label,None)
        return self.status(label)

    def stop(self,label,persist=True):
        with self.lock:
            if persist:self.preference(label,False)
            owned=[p for (name,_),p in self.children.items() if name==label and p.poll() is None]
            for p in owned:p.terminate()
            for p in owned:
                try:p.wait(timeout=12)
                except subprocess.TimeoutExpired:self.errors[label]='采集包装器未正常退出，保留实际状态待核查'
            for key,p in list(self.children.items()):
                if key[0]==label and p in owned and p.poll() is not None:self.children.pop(key)
        return self.status(label)

    def status(self,label):
        c=profiles.resolve_profile(label,False);rows={}
        with self.lock:
            for role in ROLES:
                p=self.children.get((label,role));held=runtime.lease_held(c,role)
                rows[role]={'lease_held':held,'owned_running':p is not None and p.poll() is None,'exit_code':p.poll() if p is not None else None}
                log=Path(c['home']).parent/'capture'/(role+'.log')
                if p is not None and p.poll() not in (None,0) and log.exists():rows[role]['error']=log.read_text(errors='replace')[-1600:]
        return {'enabled_preference':c.get('auto_capture',False),'roles':rows,'error':self.errors.get(label),'scope':'仅已登记的准确项目；原版2秒轮询，非系统后台服务'}

    def close(self):
        with self.lock:labels={label for label,_ in self.children}
        for label in labels:self.stop(label,persist=False)
