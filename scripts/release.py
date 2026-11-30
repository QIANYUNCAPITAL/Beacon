#!/usr/bin/env python3
"""Build a release only from tracked source plus explicitly named local binaries."""
import hashlib,io,json,subprocess,tarfile
from pathlib import Path
BASE=Path(__file__).resolve().parents[1]
NAMES=['beacon','beacon-hooks','beacon-hooks-next','beacon-policy','beacon-policy-allowance']
files=subprocess.check_output(['git','ls-files','-z'],cwd=BASE).decode().strip('\0').split('\0')
assert files and 'README.md' in files
out=BASE/'dist';out.mkdir(exist_ok=True)
archive=out/'Beacon-v0.1.0-macos-arm64.tar.gz'
hashes={n:hashlib.sha256((BASE/'native-local/bin'/n).read_bytes()).hexdigest() for n in NAMES}
with tarfile.open(archive,'w:gz') as t:
    for f in files:
        p=BASE/f
        if p.is_symlink():raise ValueError('Symlink excluded: '+f)
        t.add(p,arcname='Beacon/'+f,recursive=False)
    for n in NAMES:t.add(BASE/'native-local/bin'/n,arcname='Beacon/native-local/bin/'+n)
    for name,value in [('BINARIES.sha256.json',hashes),('PLATFORM.json',{'system':'Darwin','architecture':'arm64','version':'0.1.0'})]:
        data=(json.dumps(value,indent=2)+'\n').encode();info=tarfile.TarInfo('Beacon/'+name);info.size=len(data);info.mode=0o644;t.addfile(info,io.BytesIO(data))
(out/'SHA256SUMS').write_text(hashlib.sha256(archive.read_bytes()).hexdigest()+'  '+archive.name+'\n')
print(archive)
