"""Prepare reviewable project hook configuration; never installs hooks or starts a model."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys

from local_env import ROOT, BINARY, environment
from profile_store import canonical, resolve_profile
from policy_feedback import atomic_json

PACK = ROOT / 'work-rules'
MANIFEST = ROOT / 'work-rules-manifest.json'


def paths(label):
    c = resolve_profile(label, require_enabled=False)
    if str(canonical(c['project'])) != c['project']:
        raise ValueError('项目实际路径已变化')
    store = Path(c['home']).parent / 'work-policy'
    if store.is_symlink():
        raise ValueError('规则配置不能是符号链接')
    return c, store


def digest_files(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError('已发布规则目录无效')
    files = {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
             for p in sorted(root.rglob('*')) if p.is_file()}
    if any(p.is_symlink() for p in root.rglob('*')):
        raise ValueError('规则包不接受符号链接')
    return files


def hook_command(c, store, platform, generation=None, allowances=False, failure_mode="allow"):
    # Only the hook child gets the isolated Beacon HOME; native subscription login stays unchanged.
    home = Path(c['home'])
    env = dict(HOME=str(home), XDG_CONFIG_HOME=str(home/'.config'), XDG_DATA_HOME=str(home/'.local/share'),
               XDG_CACHE_HOME=str(home/'.cache'), BEACON_POLICY_PROVIDER=str(ROOT/'bin/beacon-policy'),
               BEACON_ENDPOINT_LOG=c['log'],
               BEACON_TELEMETRY='0', BEACON_INTEL='0', DO_NOT_TRACK='1',BEACON_POLICY_FAILURE_MODE=failure_mode)
    if allowances:
        env['BEACON_POLICY_PROVIDER']=str(ROOT/'bin/beacon-policy-allowance')
        env['BEACON_LOCAL_ALLOWANCES']=str(store/'allowances.json')
    if generation is None:
        env['BEACON_LOCAL_POLICY_STORE']=str(store)
    else:
        env['BEACON_LOCAL_POLICY_RULES']=str(store/'releases'/generation/'rules')
    return shlex.join(['env', *[k+'='+v for k,v in env.items()], str(ROOT/('bin/beacon-hooks-next' if failure_mode=='deny' or platform=='codex' else 'bin/beacon-hooks')),
                       '--platform', platform, '--log', c['log'], 'pre-tool'])


def prepare(label):
    c, store = paths(label)
    if not (store/'CURRENT').exists():
        q = subprocess.run([sys.executable,str(ROOT/'policy_feedback.py'),'--store',str(store),
                            '--beacon',str(BINARY),'init','--rules',str(PACK)],
                           env=environment(c['home']),capture_output=True,text=True,timeout=30)
        if q.returncode:
            raise ValueError(q.stderr.strip() or q.stdout.strip())
    settings = store/'host-config'
    if settings.is_symlink():
        raise ValueError('宿主配置目录不能是符号链接')
    settings.mkdir(mode=0o700,exist_ok=True)
    claude = {'disableAllHooks':False,'autoMemoryEnabled':False,
              'hooks':{'PreToolUse':[{'matcher':'*','hooks':[{'type':'command',
                       'command':hook_command(c,store,'claude'),'timeout':10}]}]}}
    gemini = {'beacon-endpoint':{'PreToolUse':[{'matcher':'*','hooks':[{'type':'command',
                       'command':hook_command(c,store,'antigravity'),'timeout':10}]}]}}
    atomic_json(str(settings/'claude-settings.json'),claude)
    atomic_json(str(settings/'gemini-hooks.json'),gemini)
    atomic_json(str(store/'scope.json'),{'schema':1,'project':c['project'],'profile':label,
                'activation':'prepared-only','default_run_entry':'observe; native project MCP; no global configuration changes',
                'explicit_policy_mode':'Claude/Codex single invocation; Gemini temporary project Hook; enforce or strict, exact project and digest required',
                'required_real_activation':'用户审阅具体规则、宿主和目录后确认；本命令不安装项目/全局Hook'})
    return review(label)


def review(label):
    c, store = paths(label)
    if any((store/name).is_symlink() for name in ['scope.json','CURRENT']):
        raise ValueError('配置与版本指针不能是符号链接')
    scope = json.loads((store/'scope.json').read_text())
    if scope['project']!=c['project'] or scope['profile']!=label:
        raise ValueError('规则配置与项目不匹配')
    generation = (store/'CURRENT').read_text().strip()
    if len(generation)!=40 or any(x not in '0123456789abcdef' for x in generation):
        raise ValueError('无效规则版本')
    if (store/'releases').is_symlink() or (store/'releases'/generation).is_symlink():
        raise ValueError('规则版本父目录不能是符号链接')
    rules = store/'releases'/generation/'rules'
    files = digest_files(rules)
    payload = dict(project=c['project'],generation=generation,files=files)
    digest = hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
    return dict(profile=label,project=c['project'],store=str(store),generation=generation,digest=digest,
                scope=scope,template=json.loads(MANIFEST.read_text()),current_files=files,
                host_configs={k:str(store/'host-config'/v) for k,v in
                              [('claude','claude-settings.json'),('gemini','gemini-hooks.json')]},
                limits=['本命令仅准备配置，不启用任何真实项目或模型任务的拦截',
                        'Claude规则模式单次settings；Gemini规则模式独占临时项目hooks.json；默认Gemini仍可能加载已有项目Hook',
                        'Codex已通过本次PreToolUse适配支持Bash与apply_patch；仅适用明确启用的本入口',
                        'enforce保留原版provider错误/2秒超时放行；strict改为拒绝；宿主不执行Hook时仍无强沙箱保证',
                        '规则匹配动作与路径，不证明实际危险或授权情况；命中需人工审阅'])


def pin_claude_settings(c, reviewed, directory):
    store=Path(c['home']).parent/'work-policy'
    if reviewed['project']!=c['project'] or reviewed['store']!=str(store):
        raise ValueError('规则摘要与项目不匹配')
    rules=store/'releases'/reviewed['generation']/'rules'
    if any(p.is_symlink() for p in [store,store/'releases',rules.parent]):
        raise ValueError('规则版本父目录不能是符号链接')
    if digest_files(rules)!=reviewed['current_files']:
        raise ValueError('已审阅规则文件已变化，拒绝启动')
    path=directory/'claude-policy-settings.json'
    atomic_json(str(path),{'disableAllHooks':False,'autoMemoryEnabled':False,
                'hooks':{'PreToolUse':[{'matcher':'*','hooks':[{'type':'command',
                    'command':hook_command(c,store,'claude',reviewed['generation'],reviewed.get('allowances_enabled',False),reviewed.get('failure_mode','allow')),'timeout':10}]}]}})
    return path


def main():
    p=argparse.ArgumentParser(description='准备/审阅本机项目工作规则配置；不安装或启用Hook')
    p.add_argument('command',choices=['prepare','review']);p.add_argument('--profile',required=True)
    a=p.parse_args()
    try:
        result=prepare(a.profile) if a.command=='prepare' else review(a.profile)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except (OSError,ValueError,KeyError,subprocess.TimeoutExpired) as error:
        p.exit(1,str(error)+'\n')


if __name__=='__main__':
    main()
