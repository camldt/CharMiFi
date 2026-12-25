#!/usr/bin/env python3
"""Minimal uninstall; refuses to operate during an active session."""
import os
import shutil
import sys
from pathlib import Path

def main():
    if os.geteuid()!=0:
        print('Run sudo python3 uninstall.py',file=sys.stderr);return 2
    if Path('/run/charmifi/active.json').exists():
        print('Stop CharMiFi and run charmifi teardown first',file=sys.stderr);return 2
    target=Path('/opt/charmifi')
    link=Path('/usr/local/bin/charmifi')
    if link.is_symlink() and link.resolve()==target/'bin/charmifi':link.unlink()
    if target.exists() and not target.is_symlink() and (target/'app/charmifi/__init__.py').is_file():
        shutil.rmtree(target)
    print('Application files removed. Evidence and mitmproxy CA profiles were NOT deleted.')
    return 0

if __name__=='__main__':sys.exit(main())
