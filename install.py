#!/usr/bin/env python3
"""Root-only installation of inspected source into non-writable paths.

DO NOT run installers from untrusted archives. This does not verify a compromised OS.
"""
import os
import shutil
import stat
import sys
from pathlib import Path

SRC=Path(__file__).resolve().parent
DEST=Path('/opt/charmifi')
LINK=Path('/usr/local/bin/charmifi')

ENTRY='''#!/usr/bin/python3 -I
import sys
sys.path.insert(0,"/opt/charmifi/app")
from charmifi.{module} import main
raise SystemExit(main())
'''


def main():
    if os.geteuid()!=0:
        print('Run sudo python3 install.py',file=sys.stderr)
        return 2
    if (Path('/run/charmifi/active.json')).exists():
        print('Stop CharMiFi before reinstalling',file=sys.stderr)
        return 2
    src=SRC/'charmifi'
    if not src.is_dir():return 2
    if any(p.is_symlink() for p in src.rglob('*')):
        print('Symlinks in source tree forbidden',file=sys.stderr)
        return 2
    # Avoid deleting arbitrary preexisting paths. Only expected directory may be replaced.
    if DEST.is_symlink():
        print('Unsafe target',file=sys.stderr);return 2
    if DEST.exists():
        if not (DEST/'app/charmifi/__init__.py').exists():
            print('Unexpected existing /opt/charmifi; refusing overwrite',file=sys.stderr);return 2
        shutil.rmtree(DEST)
    (DEST/'app').mkdir(parents=True,mode=0o755)
    shutil.copytree(src,DEST/'app/charmifi',symlinks=False,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    (DEST/'bin').mkdir(mode=0o755)
    for filename,module in (('charmifi','cli'),('charmifi-helper','helper')):
        file=DEST/'bin'/filename
        file.write_text(ENTRY.format(module=module),encoding='utf-8')
        file.chmod(0o755)
    # Ensure all installed code, script directory and parent are root-owned/non-writable.
    for p in [DEST,*DEST.rglob('*')]:
        os.chown(p,0,0)
        if p.is_dir():p.chmod(0o755)
        else:p.chmod(0o755 if p.parent==DEST/'bin' else 0o644)
    if LINK.is_symlink():
        if LINK.resolve()!=DEST/'bin/charmifi':
            print('Refusing to replace unrelated charmifi symlink',file=sys.stderr);return 2
        LINK.unlink()
    elif LINK.exists():
        print('Refusing to overwrite unrelated /usr/local/bin/charmifi',file=sys.stderr);return 2
    LINK.symlink_to(DEST/'bin/charmifi')
    (Path('/var/lib/charmifi')).mkdir(mode=0o700,parents=True,exist_ok=True)
    print('Installed CharMiFi to /opt/charmifi (root-owned).')
    print('Next: charmifi doctor, charmifi dependencies verify, charmifi run --dry-run')
    return 0

if __name__=='__main__':sys.exit(main())
