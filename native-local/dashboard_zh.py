"""Reuse the Chinese presentation layer over the upstream live dashboard."""
import argparse
import contextlib
import importlib.util
import signal
import subprocess
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from local_env import ROOT, BINARY, environment
from profile_store import resolve_profile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--profile')
    args = parser.parse_args()
    config = resolve_profile(args.profile)
    frontend, backend = config['dashboard_port'], config['backend_port']
    proc = server = thread = reader = None
    stop_signal = 0
    stopping = threading.Event()

    def stop(signum, frame):
        nonlocal stop_signal
        stop_signal = signum  # no locks, thread starts or child waits in signal handlers

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, stop)
    import profile_runtime
    lease = profile_runtime.Managed(args.profile, 'dashboard', lambda reason: stopping.set()) if args.profile else None
    with contextlib.ExitStack() as stack:
        if lease is not None:
            stack.enter_context(lease)
        try:
            for directory in [config['home'], str(Path(config['log']).parent)]:
                Path(directory).mkdir(parents=True, mode=0o700, exist_ok=True)
            spec = importlib.util.spec_from_file_location('beacon_zh', ROOT.parent / 'original-local/serve.py')
            proxy = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(proxy)
            proxy.BACKEND = backend
            proxy.FRONTEND = frontend
            if not (stopping.is_set() or stop_signal):
                handler = proxy.Proxy
                if args.profile and (Path(config['home']).parent/'work-policy/CURRENT').is_file():
                    from policy_http import make_handler
                    handler = make_handler(proxy.Proxy, config, backend)
                    original_translation = proxy.translation_script
                    def with_review_link():
                        return original_translation() + "\n" + (ROOT/"dashboard_explain.js").read_text() + "\n" + (ROOT/"section_help.js").read_text() + "\nif(window===window.top){const a=document.createElement('a');a.href='/rae/feedback/';a.textContent='规则审阅';a.style.cssText='margin-left:20px;font-weight:600';document.getElementById('beacon-local-translation-note')?.append(a);}"
                    proxy.translation_script = with_review_link
                server = ThreadingHTTPServer(('127.0.0.1', frontend), handler)
                proc = subprocess.Popen([str(BINARY), 'endpoint', 'dashboard', '--isolated', '--addr',
                                         f'127.0.0.1:{backend}', '--log-path', config['log']],
                                        cwd=config['project'], env=environment(config['home']), stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True)
                if lease is not None:
                    lease.child_started(proc.pid)
                def forward_output():
                    for line in proc.stdout:
                        print(line.replace(f'127.0.0.1:{backend}', f'127.0.0.1:{frontend}'), end='', flush=True)
                reader = threading.Thread(target=forward_output, daemon=True)
                reader.start()
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                next_scan = 0.0
                while proc.poll() is None and not stop_signal and not stopping.wait(0.1):
                    if hasattr(handler, 'policy_service') and time.monotonic() >= next_scan:
                        next_scan = time.monotonic() + 5
                        try:
                            handler.policy_service.intake()
                        except Exception as error:
                            # Service records the visible error; never retry a model or publish here.
                            handler.policy_service.scan_status = {'ok': False, 'error': str(error)}
        finally:
            if server is not None and hasattr(server.RequestHandlerClass,'policy_service'):
                server.RequestHandlerClass.policy_service.workspace.close()
            if thread is not None and thread.is_alive():
                server.shutdown()
            if proc is not None:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                if reader is not None:
                    reader.join(timeout=1)
            if server is not None:
                server.server_close()
            if lease is not None and proc is not None:
                lease.child_exited()  # ExitStack still releases the lease if writing fails
    if stop_signal:
        return 128 + stop_signal
    if lease is not None and lease.reason and lease.reason != 'disabled':
        return 1
    return 0 if proc is None or stopping.is_set() else proc.returncode


if __name__ == '__main__':
    raise SystemExit(main())
