"""Project-local environment for the upstream Beacon binary; no event implementation."""
import os
from pathlib import Path
ROOT = Path(__file__).resolve().parent
BINARY = ROOT / 'bin/beacon'
LOG = ROOT / 'logs/runtime.jsonl'
PROJECT = ROOT / 'samples/RAE-native-reuse'

def environment(beacon_home=None):
    beacon_home = Path(beacon_home) if beacon_home is not None else ROOT / 'home'
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(('BEACON_', 'OTEL_', 'XDG_')) or key in ('CODEX_HOME','CLAUDE_CONFIG_DIR','GEMINI_CLI_HOME') or key.endswith(('_API_KEY','_API_TOKEN')):
            env.pop(key, None)
    env.update(HOME=str(beacon_home), XDG_CONFIG_HOME=str(beacon_home / '.config'),
               XDG_DATA_HOME=str(beacon_home / '.local/share'), XDG_CACHE_HOME=str(beacon_home / '.cache'),
               BEACON_TELEMETRY='0', DO_NOT_TRACK='1', BEACON_INTEL='0')
    return env
