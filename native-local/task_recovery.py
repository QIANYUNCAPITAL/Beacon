"""Inspect interrupted native tasks and remove only identity-matched temporary config."""
import fcntl
import json
import os
from pathlib import Path
import uuid
from policy_feedback import atomic_json
from run_entry import receipt

def pending_config(directory):
    for name in ('gemini-mcp-lease.json','gemini-hook-lease.json'):
        p=Path(directory)/name
        if p.is_symlink():return True
        try:
            if p.exists() and json.loads(p.read_text()).get('state') in ('installed','needs-inspection','needs-process-cleanup','cleanup-conflict'):return True
        except (OSError,ValueError):return True
    return False


def recover(c,run_id):
    base=Path(c['home']).parent;rid=str(uuid.UUID(run_id));directory=base/'runs'/rid
    fd=os.open(base/'execution.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('该项目仍有执行任务，不能恢复')
        r=receipt(c,base/'runs',rid)
        if r['status'] in ('completed','recovered-interrupted') and not pending_config(directory):return {'ok':True,'receipt':r,'idempotent':True}
        journal=directory/'native-process.json'
        if journal.is_symlink():raise ValueError('进程记录不能是链接')
        process=json.loads(journal.read_text()) if journal.exists() else None
        mcp=directory/'gemini-mcp-lease.json';hook=directory/'gemini-hook-lease.json'
        if process is None and mcp.is_file():process=json.loads(mcp.read_text())
        if not isinstance(process,dict) or process.get('project')!=c['project']:raise ValueError('原生进程记录不属于本项目，保留现场')
        pgid=process.get('child_pgid') if isinstance(process,dict) else None
        if type(pgid) is not int or pgid<=1:raise ValueError('缺少完整原生进程组记录，无法证明原客户端已退出；保留现场')
        try:os.killpg(pgid,0)
        except ProcessLookupError:pass
        else:raise ValueError('原生客户端进程组仍存在，请先正常停止；不按记录PID杀进程')
        cleaned={}
        if hook.exists():
            from gemini_policy_hook import recover as recover_hook
            data=json.loads(hook.read_text())
            if data['state'] not in ('removed','explicitly-recovered'):cleaned['hook']=recover_hook(c,directory)
        if mcp.exists():
            from native_mcp import recover as recover_mcp
            cleaned['mcp']=recover_mcp(c,directory)
        r.update(status='recovered-interrupted',recovery='native group absent; owned config inspected; no replay',recovery_task_success=False,
                 error='原任务中断记录已恢复，不证明任务成功，也不回滚产物或重新调用模型')
        atomic_json(str(directory/'receipt.json'),r)
        state=base/'ui-jobs'/rid/'state.json'
        if state.exists():
            row=json.loads(state.read_text());row['state']='recovered-interrupted';atomic_json(str(state),row)
        return {'ok':True,'receipt':r,'cleaned':cleaned}
