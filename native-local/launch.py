"""Start the upstream binary with explicit project-local paths, not another runtime."""
import argparse
import json
import os
from pathlib import Path

from local_env import BINARY, LOG, PROJECT, ROOT, environment
from profile_store import resolve_profile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['dashboard', 'mcp', 'sync-fixture', 'watch-claude', 'watch-codex', 'watch-gemini'])
    parser.add_argument('--profile', help='明确选择已登记并启用的项目')
    parser.add_argument('--once', action='store_true', help='只同步一次，不持续采集')
    args = parser.parse_args()
    if args.once and not args.command.startswith('watch-'):
        parser.error('--once只适用于采集同步')
    if args.command == 'sync-fixture' and args.profile is not None:
        parser.error('sync-fixture不接受项目配置，避免写入错误项目')
    log, project = LOG, PROJECT
    if args.command != 'sync-fixture':
        config = resolve_profile(args.profile)
        log, project = config['log'], config['project']
    if args.command.startswith('watch-'):
        if args.command == 'watch-claude':
            command = ['endpoint', 'claude', 'sync', '--project-dir', config['claude_project_dir'], '--state', config['state']]
            if args.profile:
                command += ['--workspace', project]
        elif args.command == 'watch-codex':
            command = ['endpoint', 'codex', 'sync', '--codex-dir', config['codex_dir'], '--workspace', project,
                       '--index-db', config['codex_index_db'], '--state', config['codex_state']]
        else:
            command = ['endpoint', 'antigravity', 'sync', '--brain-dir', config['gemini_brain_dir'],
                       '--workspace', project, '--state', config['gemini_state']]
        command += ['--json']
        if not args.once:
            command += ['--watch', '--interval', '2s']
    elif args.command == 'dashboard':
        command = ['endpoint', 'dashboard', '--isolated', '--addr', f"127.0.0.1:{config['backend_port']}"]
    elif args.command == 'mcp':
        command = ['mcp', 'serve', '--isolated', '--transport', 'stdio']
    else:
        command = ['endpoint', 'claude', 'sync', '--projects-dir', str(ROOT / 'samples/claude-projects'),
                   '--state', str(ROOT / 'state/claude.json'), '--json']
    command += ['--log-path', str(log)]
    beacon_home = config['home'] if args.command != 'sync-fixture' else str(ROOT / 'home')
    def prepare():
        for directory in [beacon_home, str(Path(log).parent), str(Path(config['state']).parent)]:
            Path(directory).mkdir(parents=True, mode=0o700, exist_ok=True)
    supervised = args.profile and not args.once and (args.command.startswith('watch-') or args.command == 'dashboard')
    if supervised:
        # Named persistent watch/dashboard: lease + own Popen child so `disable` can stop it gracefully.
        # Persistent mcp stays unsupervised (read-only, concurrent sessions); --once stays direct exec (bounded).
        import profile_runtime
        role = 'dashboard' if args.command == 'dashboard' else args.command[len('watch-'):]
        raise SystemExit(profile_runtime.supervise(args.profile, role, [str(BINARY), *command], project,
                                                   environment(beacon_home), prepare=prepare))
    if args.profile:
        prepare()
    os.chdir(project)
    os.execve(str(BINARY), [str(BINARY), *command], environment(beacon_home))


if __name__ == '__main__':
    main()
