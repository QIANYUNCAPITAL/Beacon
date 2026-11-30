#!/usr/bin/env python3
"""Portable launcher: build, initialize, inspect and run the local dashboard."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import webbrowser

BASE=Path(__file__).resolve().parent
APP=BASE/'native-local'
sys.path.insert(0,str(APP))

def check_platform():
    if sys.version_info<(3,11):raise ValueError('需要Python 3.11或更新版本')
    if sys.platform!='darwin':raise ValueError('当前发行版仅支持macOS；其他平台尚未验证')

def setup(build=False):
    check_platform()
    if not shutil.which('git'):raise ValueError('未找到git；请先安装Apple命令行工具或Git')
    target=BASE/'PLATFORM.json'
    if target.is_file() and not build:
        expected=json.loads(target.read_text())
        if platform.machine()!=expected['architecture']:raise ValueError('此预编译包仅支持'+expected['architecture']+'；请下载对应平台或从源码构建')
    binaries=APP/'bin';binaries.mkdir(exist_ok=True)
    names=['beacon','beacon-hooks','beacon-hooks-next','beacon-policy','beacon-policy-allowance']
    if build or any(not (binaries/n).is_file() for n in names):
        go=shutil.which('go')
        if not go:raise ValueError('源码安装需要Go（工具链按go.mod自动选择）；或下载带二进制的macOS发行包')
        for module,target,package in [('beacon-hooks','beacon-hooks-next','.'),('beacon','beacon','.'),('beacon','beacon-policy-allowance','./cmd/local-policy-provider')]:
            print('正在构建 '+target,flush=True)
            subprocess.run([go,'build','-trimpath','-o',str(binaries/target),package],cwd=BASE/'native/cli'/module,check=True)
            if target=='beacon-hooks-next':shutil.copy2(binaries/target,BASE/'native/cli/beacon/internal/embedded/hooks.bin')
        shutil.copy2(binaries/'beacon-hooks-next',binaries/'beacon-hooks')
        shutil.copy2(binaries/'beacon-policy-allowance',binaries/'beacon-policy')
    manifest=BASE/'BINARIES.sha256.json'
    if manifest.is_file() and not build:
        values=json.loads(manifest.read_text())
        for n in names:
            actual=hashlib.sha256((binaries/n).read_bytes()).hexdigest()
            if values.get(n)!=actual:raise ValueError('二进制校验失败：'+n+'；请重新下载完整发行包')
    for n in names:(binaries/n).chmod(0o755)
    from distribution_config import save
    save({})
    print('本机环境已准备。账号登录由你在厂商客户端完成；没有修改全局Hook或启动系统服务。')

def initialize(name,path,port):
    from profile_store import profiles,register,set_enabled
    from work_policy import prepare
    path=Path(path).expanduser().resolve(strict=True)
    old=next((m for m in profiles() if m['label']==name),None)
    if old:
        if old['path']!=str(path):raise ValueError('同名项目指向另一目录，未覆盖')
        return old
    meta=register(name,str(path),port,port+3)
    set_enabled(name,True,str(path))
    prepare(name)
    print('项目已登记：'+name+'。记录未自动开启，规则也未套用到任何模型任务。')
    return meta

def default_profile():
    from profile_store import profiles
    values=profiles()
    if values:return values[0]['label']
    folder=BASE/'projects/Beacon';folder.mkdir(parents=True,exist_ok=True)
    initialize('Beacon',folder,8960)
    return 'Beacon'

def doctor():
    from distribution_config import readiness
    return dict(python=sys.version.split()[0],platform=platform.platform(),architecture=platform.machine(),git=bool(shutil.which('git')),go=bool(shutil.which('go')),binaries={n:(APP/'bin'/n).is_file() for n in ['beacon','beacon-hooks-next','beacon-policy-allowance']},**readiness())

def start(name,no_browser):
    check_platform()
    from profile_store import resolve_profile
    from work_policy import prepare
    c=resolve_profile(name);prepare(name)
    command=[sys.executable,str(APP/'dashboard_zh.py'),'--profile',name]
    def interrupted(signum,frame):raise KeyboardInterrupt()
    previous={sig:signal.getsignal(sig) for sig in (signal.SIGTERM,signal.SIGHUP)}
    for sig in previous:signal.signal(sig,interrupted)
    process=subprocess.Popen(command,cwd=APP,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    opened=False
    try:
        for line in process.stdout:
            print(line,end='',flush=True)
            if not no_browser and not opened:
                match=re.search(r'http://127\.0\.0\.1:\d+/\?token=[A-Za-z0-9_-]+',line)
                if match:webbrowser.open(match.group());opened=True
        if process.wait():raise ValueError('工作台未正常启动，请检查端口占用和上方错误')
    except KeyboardInterrupt:pass
    finally:
        if process.poll() is None:
            process.terminate()
            try:process.wait(timeout=15)
            except subprocess.TimeoutExpired:process.kill();process.wait()
        for sig,handler in previous.items():signal.signal(sig,handler)

def main():
    p=argparse.ArgumentParser(description='Beacon 中文本机版：安装与前端配置')
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('setup',help='检查环境，必要时构建本机二进制');a.add_argument('--build',action='store_true')
    a=sub.add_parser('doctor',help='检查已安装路径，不调用模型');a.add_argument('--json',action='store_true')
    a=sub.add_parser('init',help='明确登记一个已有项目');a.add_argument('--name',required=True);a.add_argument('--path',required=True);a.add_argument('--port',type=int,default=8960)
    a=sub.add_parser('start',help='启动前台工作台；Ctrl-C停止');a.add_argument('--profile');a.add_argument('--no-browser',action='store_true')
    a=sub.add_parser('configure',help='配置本机型号或Gemini账号，不存凭据');a.add_argument('--gemini-account');a.add_argument('--provider',choices=['claude','codex','gemini']);a.add_argument('--model');a.add_argument('--executable')
    a=sub.add_parser('self-test',help='运行无模型、无真实项目的隔离验收')
    args=p.parse_args()
    if args.command=='setup':setup(args.build)
    elif args.command=='doctor':print(json.dumps(doctor(),ensure_ascii=False,indent=2))
    elif args.command=='init':check_platform();initialize(args.name,args.path,args.port)
    elif args.command=='start':start(args.profile or default_profile(),args.no_browser)
    elif args.command=='configure':
        from distribution_config import save
        change={}
        if args.gemini_account is not None:change['gemini_account']=args.gemini_account
        if args.model or args.executable:
            if not args.provider:raise ValueError('指定型号或工具路径时需要--provider')
            if args.model:change['models']={args.provider:args.model}
            if args.executable:change['commands']={args.provider:args.executable}
        save(change);print('本安装目录的设置已保存；未登录或切换任何账号。')
    else:subprocess.run([sys.executable,str(BASE/'tests/smoke.py')],cwd=BASE,check=True)

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.CalledProcessError) as e:
        print('无法继续：'+str(e),file=sys.stderr);sys.exit(1)
