"""Installation-local, non-secret settings. Never imports a developer's home configuration."""
import json
import os
from pathlib import Path
import shutil
import tempfile

BASE = Path(__file__).resolve().parent.parent
FILE = BASE / 'settings.local.json'
MODELS = {'claude':'claude-sonnet-5-5','codex':'gpt-6.2-sol','gemini':'gemini-4-neon-low'}

def load():
    commands = {p:shutil.which(name) or '' for p,name in [('claude','claude'),('codex','codex'),('gemini','agy')]}
    app = Path('/Applications/Gemini.app/Contents/Helpers/agy')
    if not commands['gemini'] and app.is_file():commands['gemini']=str(app)
    result={'commands':commands,'models':dict(MODELS),'gemini_account':''}
    if FILE.exists():
        if FILE.is_symlink():raise ValueError('本机设置不能是链接')
        saved=json.loads(FILE.read_text())
        for k in ('commands','models'):result[k].update(saved.get(k,{}))
        result['gemini_account']=saved.get('gemini_account','')
    return result

def save(value):
    current=load()
    if set(value)-{'commands','models','gemini_account'}:raise ValueError('未知设置字段')
    for kind in ('commands','models'):
        for provider,item in value.get(kind,{}).items():
            if provider not in MODELS or not isinstance(item,str) or len(item)>1000 or any(c in item for c in '\0\n\r'):raise ValueError('模型或工具字段无效')
            if kind=='commands' and item:
                path=Path(item).expanduser().resolve(strict=True)
                if not path.is_file() or not os.access(path,os.X_OK):raise ValueError('工具须为本机已有可执行文件')
                item=str(path)
            if kind=='models' and not item.strip():raise ValueError('模型名称不能为空')
            current[kind][provider]=item.strip()
    if 'gemini_account' in value:
        account=value['gemini_account'].strip().lower()
        if account and ('@' not in account or len(account)>254 or any(c.isspace() for c in account)):raise ValueError('Gemini账号须为你自己的邮箱')
        current['gemini_account']=account
    fd,tmp=tempfile.mkstemp(dir=BASE,prefix='.settings-')
    try:
        with os.fdopen(fd,'w') as f:json.dump(current,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,FILE)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return current

def readiness():
    c=load()
    return dict(settings=c,tools={p:bool(v and os.path.isfile(v) and os.access(v,os.X_OK)) for p,v in c['commands'].items()},note='只检查工具路径；账号登录、型号可用性与实际调用需另行验证。')
