"""Local Chinese presentation proxy; official Beacon remains the data backend."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import http.client
import os
import subprocess
import threading

ROOT = Path(__file__).resolve().parent
BACKEND = 8881
FRONTEND = 8880


def translation_script():
    mapping = (ROOT / 'zh-map.json').read_text() if (ROOT / 'zh-map.json').exists() else '{}'
    return 'window.__BEACON_ZH=' + mapping + ';\n' + (ROOT / 'zh.js').read_text()


class Proxy(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Host') not in (f'127.0.0.1:{FRONTEND}', f'localhost:{FRONTEND}'):
            self.send_error(403)
            return
        translate = self.path.split('?')[0] == '/__zh.js'
        conn = http.client.HTTPConnection('127.0.0.1', BACKEND, timeout=20)
        headers = {'Host': f'127.0.0.1:{BACKEND}',
                   'Cookie': self.headers.get('Cookie', ''), 'Accept-Encoding': 'identity'}
        # Authenticate even translation resources through the official token gate.
        conn.request('GET', '/favicon.svg' if translate else self.path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        response_headers = list(response.getheaders())
        mime = response.getheader('Content-Type', '')
        if response.status == 200 and translate:
            body = translation_script().encode('utf-8')
            mime = 'application/javascript; charset=utf-8'
        elif response.status == 200 and 'text/html' in mime:
            page = body.decode('utf-8')
            if self.path.startswith('/lenses/frame/'):
                # Lens CSP permits inline scripts but forbids networking. Keep it intact.
                script = translation_script()
                insertion = '<script>' + script.replace('</script', '<\\/script') + '</script>'
            else:
                insertion = '<script src="/__zh.js" defer></script>'
            parts = page.rsplit('</body>', 1)
            body = (parts[0] + insertion + '</body>' + parts[1] if len(parts) == 2 else page).encode('utf-8')
        self.send_response(response.status)
        for key, value in response_headers:
            if key.lower() not in ('content-length', 'content-type', 'transfer-encoding', 'connection'):
                self.send_header(key, value)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        conn.close()

    def log_message(self, *args):
        pass  # Never persist launch tokens in HTTP access logs.


def main():
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(('BEACON_', 'OTEL_')):
            env.pop(key, None)
    env.update(HOME=str(ROOT / 'home'), XDG_CONFIG_HOME=str(ROOT / 'home/.config'),
               XDG_DATA_HOME=str(ROOT / 'home/.local/share'),
               BEACON_TELEMETRY='0', DO_NOT_TRACK='1')
    binary = ROOT.parent / 'native-local/bin/beacon'
    proc = subprocess.Popen([str(binary), 'endpoint', 'dashboard', '--addr',
                             f'127.0.0.1:{BACKEND}', '--log-path',
                             str(ROOT / 'capture/runtime.jsonl')], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    server = ThreadingHTTPServer(('127.0.0.1', FRONTEND), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for line in proc.stdout:
            print(line.replace(f'127.0.0.1:{BACKEND}', f'127.0.0.1:{FRONTEND}'),
                  end='', flush=True)
    finally:
        server.shutdown()
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == '__main__':
    main()
