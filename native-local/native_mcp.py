"""Host configuration for the original isolated Beacon MCP; no protocol proxy."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path
from local_env import BINARY

TOOLS = {'search_activity','summarize_activity','get_activity_event','list_activity_filters','search_memory','get_memory','get_memory_context'}


def server(c):
    home=Path(c['home'])
    return {'command':str(BINARY),'args':['mcp','serve','--isolated','--log-path',c['log']],
            'env':{'HOME':str(home),'XDG_CONFIG_HOME':str(home/'.config'),'XDG_DATA_HOME':str(home/'.local/share'),
                   'XDG_CACHE_HOME':str(home/'.cache'),'BEACON_TELEMETRY':'0','BEACON_INTEL':'0','DO_NOT_TRACK':'1'}}


NAME='mcp_config.json'
DONE=('removed','explicitly-recovered','absent-recovered')


def _read_regular(dirfd, limit):
    """Open NAME below dirfd without following links; return (stat, bytes). Non-regular files give no content."""
    fd=os.open(NAME,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dirfd)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        return st,(f.read(limit) if stat.S_ISREG(st.st_mode) else None)


def _journal(directory):
    return Path(directory)/'gemini-mcp-lease.json'


@contextmanager
def gemini_config(c, directory):
    """Never overwrites user config. Remove only our unchanged inode after owned host stops."""
    from policy_feedback import atomic_json
    agents=Path(c['project'])/'.agents'
    if agents.is_symlink():raise ValueError('项目.agents不能是链接')
    agents.mkdir(mode=0o700,exist_ok=True)
    lock=Path(c['home']).parent/'gemini-mcp.lock'
    with os.fdopen(os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+') as lease:
        try:fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('已有本项目Gemini MCP配置使用者')
        path=agents/NAME;data=(json.dumps({'mcpServers':{'beacon':dict(server(c),enabledTools=sorted(TOOLS),tools={t:{'eager':True} for t in TOOLS})}},ensure_ascii=False,indent=2)+'\n').encode()
        record=_journal(directory)
        meta={'project':c['project'],'path':str(path),'sha256':hashlib.sha256(data).hexdigest(),'state':'preparing',
              'limits':'SIGKILL后需显式recover；记录的宿主进程组消失且文件inode/device/hash全匹配才移除'}
        atomic_json(str(record),meta)
        dfd=os.open(agents,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            try:fd=os.open(NAME,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dfd)
            except FileExistsError:
                meta['state']='install-refused';atomic_json(str(record),meta)
                raise ValueError('已有项目MCP配置，拒绝覆盖；请先核对并明确合并')
            ident=os.fstat(fd);complete=False
            try:
                with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
                complete=True
                meta.update(state='installed',device=ident.st_dev,inode=ident.st_ino)
                atomic_json(str(record),meta)
                yield meta
            finally:
                try:saved=json.loads(record.read_text())
                except (OSError,ValueError):saved={}
                if saved.get('child_pgid'):meta['child_pgid']=saved['child_pgid']  # never lose a pgid recorded after our snapshot
                try:
                    st,actual=_read_regular(dfd,len(data)+1)
                    same=actual is not None and (st.st_dev,st.st_ino)==(ident.st_dev,ident.st_ino) and (actual==data if complete else data.startswith(actual))
                except OSError:same=False
                if meta.get('retain_config') or not same or agents.is_symlink():
                    meta['state']='needs-inspection'
                else:
                    try:
                        latest=os.stat(NAME,dir_fd=dfd,follow_symlinks=False)
                        if (latest.st_dev,latest.st_ino)!=(ident.st_dev,ident.st_ino):raise OSError
                        os.unlink(NAME,dir_fd=dfd);meta['state']='removed'
                    except OSError:meta['state']='needs-inspection'
                atomic_json(str(record),meta)
        finally:os.close(dfd)


def record_mcp_child(directory, pid):
    """Atomically add the native host process group to the MCP journal."""
    from policy_feedback import atomic_json
    record=_journal(directory)
    if record.is_symlink():raise ValueError('MCP记录不能是符号链接')
    data=json.loads(record.read_text());data['child_pgid']=pid
    atomic_json(str(record),data);return data


def recover(c, directory):
    """Explicit recovery of our own leftover file; never kills processes."""
    from policy_feedback import atomic_json
    record=_journal(directory)
    if record.is_symlink():raise ValueError('MCP恢复记录不能是符号链接')
    data=json.loads(record.read_text())
    expected=Path(c['project'])/'.agents'/NAME
    if data.get('project')!=c['project'] or data.get('path')!=str(expected):raise ValueError('MCP恢复记录不属于本项目')
    if data.get('state') in DONE:return data
    if data.get('state') not in ('installed','needs-inspection','needs-process-cleanup'):raise ValueError('MCP记录不处于可恢复状态')
    if not all(isinstance(data.get(k),int) for k in ('device','inode')) or not isinstance(data.get('sha256'),str):raise ValueError('MCP记录缺少精确设备/inode/hash')
    try:lock_fd=os.open(Path(c['home']).parent/'gemini-mcp.lock',os.O_RDWR|os.O_NOFOLLOW)
    except OSError:raise ValueError('无法确认MCP租约锁，保留现场')
    with os.fdopen(lock_fd,'r+') as lease:
        try:fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('MCP配置仍有持锁任务，不能恢复')
        pgid=data.get('child_pgid')
        if not isinstance(pgid,int) or pgid<=1:raise ValueError('没有完整宿主进程组记录，无法证明无残留客户端；保留现场待人工核对')
        try:os.killpg(pgid,0)
        except ProcessLookupError:pass
        else:raise ValueError('记录的宿主进程组仍存在；不按记录杀进程，先核对停止')
        if expected.parent.is_symlink():raise ValueError('项目.agents不能是链接')
        try:dfd=os.open(expected.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        except FileNotFoundError:dfd=None
        except OSError:raise ValueError('项目.agents不可安全打开，保留现场')
        try:
            try:
                if dfd is None:raise FileNotFoundError()
                st,content=_read_regular(dfd,65537)
            except FileNotFoundError:
                if data['state']!='installed':raise ValueError('配置文件不存在且记录不是installed，保留现场')
                data.update(state='absent-recovered',original_state='installed',task_success=False)
                atomic_json(str(record),data);return data
            except OSError:raise ValueError('配置不是可安全读取的普通文件，保留现场')
            if content is None or (st.st_dev,st.st_ino)!=(data['device'],data['inode']) or hashlib.sha256(content).hexdigest()!=data['sha256']:
                raise ValueError('MCP配置身份或内容不符，保留现场，不自动清理')
            latest=os.stat(NAME,dir_fd=dfd,follow_symlinks=False)
            if (latest.st_dev,latest.st_ino)!=(st.st_dev,st.st_ino):raise ValueError('恢复前MCP配置被替换；保留现场')
            os.unlink(NAME,dir_fd=dfd)
            data.update(state='explicitly-recovered',task_success=False)
            atomic_json(str(record),data);return data
        finally:
            if dfd is not None:os.close(dfd)
