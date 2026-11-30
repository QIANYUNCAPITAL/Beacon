"""Project-scoped native Codex entry; uses subscription login and 7 approved reads."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from local_env import ROOT, BINARY
from profile_store import resolve_profile

def toml_value(value):
    if isinstance(value,dict):return '{'+','.join(json.dumps(k)+'='+toml_value(v) for k,v in value.items())+'}'
    if isinstance(value,list):return '['+','.join(toml_value(v) for v in value)+']'
    return json.dumps(value,ensure_ascii=False)


from native_mcp import TOOLS,server


def main():
    parser = argparse.ArgumentParser(description='使用本项目 Beacon MCP 启动原生 Codex；不改全局配置')
    parser.add_argument('prompt', nargs='?', help='任务；省略时从标准输入读取')
    parser.add_argument('--sandbox', choices=['read-only', 'workspace-write'], default='read-only')
    parser.add_argument('--json', action='store_true', help='输出原生 JSON 事件流')
    parser.add_argument('--profile')
    parser.add_argument('--policy-config',help='本次已审阅规则配置，由统一入口生成')
    args = parser.parse_args()
    live = resolve_profile(args.profile)
    project = Path(live['project'])
    beacon_env = {'HOME': live['home'], 'BEACON_TELEMETRY':'0', 'DO_NOT_TRACK':'1', 'BEACON_INTEL':'0'}
    beacon_env.update(XDG_CONFIG_HOME=str(Path(live['home']) / '.config'),
                          XDG_DATA_HOME=str(Path(live['home']) / '.local/share'),
                          XDG_CACHE_HOME=str(Path(live['home']) / '.cache'))
    if args.profile:
        Path(live['home']).mkdir(parents=True, mode=0o700, exist_ok=True)
        Path(live['log']).parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        config = dict(server(live),enabled_tools=sorted(TOOLS),tools={t:{'approval_mode':'approve'} for t in TOOLS})
    else:
        config = tomllib.loads((project / '.codex/config.toml').read_text())['mcp_servers']['beacon']
        old_env = {k: beacon_env[k] for k in ('HOME', 'BEACON_TELEMETRY', 'DO_NOT_TRACK', 'BEACON_INTEL')}
        if config['env'] != old_env:
            parser.error('旧项目MCP环境已改变，需明确核对配置')
        config['env'] = beacon_env
    if set(config['enabled_tools']) != TOOLS or set(config['tools']) != TOOLS:
        parser.error('项目配置必须且只能包含已授权的 7 个只读工具')
    if any(v != {'approval_mode': 'approve'} for v in config['tools'].values()):
        parser.error('只接受已授权的逐工具配置')
    expected = ['mcp', 'serve', '--isolated', '--log-path', live['log']]
    if config['command'] != str(BINARY) or config['args'] != expected:
        parser.error('MCP 必须指向本项目原版内核和隔离日志')
    expected_env = beacon_env
    if config['env'] != expected_env:
        parser.error('MCP 环境必须保持本项目隔离配置')
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(('BEACON_', 'OTEL_')) or key.endswith(('_API_KEY', '_API_TOKEN')) or key in ('OPENAI_BASE_URL', 'CODEX_API_KEY', 'CLAUDE_CONFIG_DIR', 'GEMINI_CLI_HOME'):
            env.pop(key, None)
    from distribution_config import load as distribution_settings
    cli = distribution_settings()['commands']['codex']
    if not cli:
        parser.error('未找到原生 Codex CLI')
    login = subprocess.run([cli, 'login', 'status'], env=env, capture_output=True, text=True)
    if login.returncode or 'ChatGPT' not in login.stdout + login.stderr:
        parser.error('需要已有的 ChatGPT 订阅登录，不转付费 API')
    command = [cli, 'exec', '--ignore-user-config', '--sandbox', args.sandbox,
               '--skip-git-repo-check', '-C', str(project), '-m', distribution_settings()['models']['codex'],
               '-c', 'model_reasoning_effort="low"']
    if args.policy_config:
        from work_policy import review,hook_command
        path=Path(args.policy_config)
        if path.is_symlink():parser.error('规则配置不能是链接')
        approved=json.loads(path.read_text());now=review(args.profile)
        if any(approved.get(k)!=now[k] for k in ('project','store','digest','generation','current_files')):
            parser.error('规则配置与当前已审阅版本不符')
        hook=hook_command(live,Path(approved['store']),'codex',approved['generation'],approved.get('allowances_enabled',False),approved.get('failure_mode','allow'))
        # Only this vetted, exact command is supplied. No global hook trust is changed.
        definition={'matcher':'.*','hooks':[{'type':'command','command':hook,'timeout':10}]}
        command+=['-c','hooks.PreToolUse='+toml_value([definition]), '--dangerously-bypass-hook-trust']
    if args.json:
        command.append('--json')
    def flatten(prefix, value):
        for key, item in value.items():
            name = prefix + '.' + key
            if isinstance(item, dict):
                yield from flatten(name, item)
            else:
                yield name, item
    for name, value in flatten('mcp_servers.beacon', config):
        command += ['-c', name + '=' + json.dumps(value, ensure_ascii=False)]
    prompt = args.prompt if args.prompt is not None else sys.stdin.read()
    if not prompt.strip():
        parser.error('任务不能为空')
    command += ['--', prompt]
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    if devnull != 0:
        os.close(devnull)
    os.chdir(project)
    os.execve(cli, command, env)


if __name__ == '__main__':
    main()
