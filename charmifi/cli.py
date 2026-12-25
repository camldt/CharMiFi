"""Unprivileged CLI. All dangerous operations are delegated to installed root-owned helper."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from . import __version__
from .dependencies import audit
from .discovery import os_identity, interfaces, default_wan, ap_supported
from .system import sanitize_display
from .validation import ValidationError, validate_run

HELPER='/opt/charmifi/bin/charmifi-helper'


def parser():
    p=argparse.ArgumentParser(prog='charmifi',description='Deterministic Wi-Fi test lab (alpha)')
    p.add_argument('--version',action='version',version=__version__)
    sub=p.add_subparsers(dest='command',required=True)
    d=sub.add_parser('doctor',help='Read-only host inventory and package integrity report')
    d.add_argument('--json',action='store_true')
    sub.add_parser('wifi',help='List detected network interfaces')
    deps=sub.add_parser('dependencies',help='Dependency inventory and optional apt installation')
    deps.add_argument('action',choices=['verify','install'])
    deps.add_argument('--yes',action='store_true',help='Explicitly approve apt installation')
    deps.add_argument('--with-mitm',action='store_true')
    r=sub.add_parser('run',help='Start foreground AP, DHCP, NAT and capture')
    r.add_argument('--flavor',choices=['auto','kali-vm','raspberry-pi'],default='auto')
    r.add_argument('--topology',choices=['auto','rpi-ethernet-wifi','rpi-wifi-usb'],default='auto')
    r.add_argument('--ap-iface')
    r.add_argument('--wan-iface')
    r.add_argument('--network')
    r.add_argument('--ssid')
    r.add_argument('--password',help='Visible in shell history; avoid on shared computers')
    r.add_argument('--channel',type=int,default=6)
    r.add_argument('--country',default='CL')
    r.add_argument('--capture',action='store_true',help='Stream tcpdump observations to console')
    r.add_argument('--src',help='AP-side capture IP or CIDR')
    r.add_argument('--dst',help='Destination IP or CIDR capture filter')
    r.add_argument('--port',type=int)
    r.add_argument('--output',help='Output directory (created by calling user)')
    r.add_argument('--format',choices=['pcap','json','both'],default='both')
    r.add_argument('--emudhra',action='store_true',help='Safe lab MITM mode; NOT native compromised-CA signing')
    r.add_argument('--verbose','-v',action='store_true')
    r.add_argument('--silent',action='store_true')
    r.add_argument('--watch',action=argparse.BooleanOptionalAction,default=True)
    r.add_argument('--recovery',choices=['none','safe'],default='safe')
    r.add_argument('--dry-run',action='store_true')
    cl=sub.add_parser('clients',help='List connected Wi-Fi clients')
    cl.add_argument('action',choices=['list'])
    fw=sub.add_parser('firewall',help='Manage session-scoped allow/drop rules')
    fwsub=fw.add_subparsers(dest='action',required=True)
    fa=fwsub.add_parser('add')
    fa.add_argument('--src',required=True);fa.add_argument('--dst',required=True)
    fa.add_argument('--proto',choices=['tcp','udp'],required=True)
    fa.add_argument('--dport',type=int,required=True)
    fa.add_argument('--action',choices=['allow','drop'],required=True)
    fwsub.add_parser('list')
    fr=fwsub.add_parser('remove');fr.add_argument('--id',required=True)
    sub.add_parser('status',help='Show current session')
    sub.add_parser('teardown',help='Remove a stale session safely')
    diag=sub.add_parser('diagnose',help='Parse logs from an exported JSONL evidence file')
    diag.add_argument('file',help='Path to events.jsonl')
    return p


def show(event:dict,verbose:bool,silent:bool):
    if silent:return
    kind=event.get('kind','EVENT')
    if kind=='DEBUG' and not verbose:return
    if kind=='TRAFFIC' and not verbose:
        # Even without --verbose, display network traffic as requested.
        pass
    component=sanitize_display(event.get('component','CHARMIFI'),24)
    message=sanitize_display(event.get('message',''),400)
    print(f'[{kind}] [{component}] {message}',flush=True)
    if event.get('state') and (event.get('component')=='STATUS'):
        print(json.dumps(event['state'],indent=2),flush=True)
    for field in ('clients','rules'):
        if field in event:
            print(json.dumps(event[field],indent=2),flush=True)
    if event.get('plan'):
        print(json.dumps(event['plan'],indent=2),flush=True)


def privileged(operation:str,payload:dict|None=None,*,silent=False,verbose=False)->int:
    helper=Path(HELPER)
    if not helper.is_file():
        print('CharMiFi not installed. Run: sudo python3 install.py',file=sys.stderr)
        return 2
    if os.geteuid()==0:
        print('Run `charmifi` as a normal user; CLI must not run as root.',file=sys.stderr)
        return 2
    command=['/usr/bin/sudo','--',HELPER,operation]
    try:
        p=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           text=True,bufsize=1)
    except OSError as exc:
        print(f'Could not start privileged helper: {exc}',file=sys.stderr)
        return 2
    assert p.stdin and p.stdout and p.stderr
    p.stdin.write(json.dumps(payload or {},ensure_ascii=True)+'\n');p.stdin.close()
    try:
        for line in p.stdout:
            try:obj=json.loads(line)
            except json.JSONDecodeError:
                if verbose and not silent:print('[HELPER] Unstructured response suppressed',file=sys.stderr)
                continue
            show(obj,verbose,silent)
    except KeyboardInterrupt:
        # SIGINT should be forwarded by the terminal to foreground process group, or ask helper to stop.
        if p.poll() is None:
            try:p.terminate()
            except ProcessLookupError:pass
        # Ask the installed helper to clean stale state if the sudo monitor exits first.
        try:
            subprocess.run(['/usr/bin/sudo','-n','--',HELPER,'teardown'],input='{}\n',text=True,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        except (OSError,subprocess.TimeoutExpired):
            pass
    p.wait()
    err=p.stderr.read()
    if p.returncode:
        # --silent hides runtime output but preserves actionable failures on stderr.
        print(f'CharMiFi exited with code {p.returncode}: {sanitize_display(err[:500])}',file=sys.stderr)
    elif err and verbose and not silent:
        print(sanitize_display(err[:500]),file=sys.stderr)
    return p.returncode


def diagnose_file(path:str):
    from .diagnostics import analyze
    p=Path(path)
    if not p.is_file() or p.stat().st_size>30*1024*1024:
        raise ValidationError('Expected existing JSONL file <= 30 MiB')
    matches=0
    with p.open(encoding='utf-8',errors='replace') as fh:
        for i,line in enumerate(fh):
            if i>=100000:break
            try:event=json.loads(line)
            except (ValueError,TypeError):continue
            msg=event.get('message','') if type(event) is dict else ''
            if type(msg) is not str:continue
            for finding in analyze(msg):
                print(json.dumps(finding,ensure_ascii=False));matches+=1
    print(f'Deterministic findings: {matches}')


def main(argv=None):
    a=parser().parse_args(argv)
    try:
        if a.command=='doctor':
            data={'version':__version__,'platform':os_identity(),'interfaces':interfaces(),
                  'default_wan':default_wan(),'dependencies':audit()}
            if a.json:print(json.dumps(data,indent=2))
            else:
                print(json.dumps(data,indent=2))
            return 0
        if a.command=='wifi':
            found=interfaces()
            for it in found:
                if it['is_wifi']:
                    it['supports_ap']=ap_supported(it['name'])
            print(json.dumps(found,indent=2))
            return 0
        if a.command=='dependencies':
            if a.action=='verify':
                print(json.dumps(audit(),indent=2));return 0
            if not a.yes:
                raise ValidationError('Dependency installation requires --yes')
            return privileged('install',{'with_mitm':a.with_mitm})
        if a.command in ('status','teardown'):
            return privileged(a.command)
        if a.command=='clients':
            return privileged('clients')
        if a.command=='firewall':
            if a.action=='list':return privileged('firewall-list')
            if a.action=='add':return privileged('firewall-add',{'src':a.src,'dst':a.dst,'proto':a.proto,'dport':a.dport,'action':a.action})
            return privileged('firewall-remove',{'id':a.id})
        if a.command=='diagnose':
            diagnose_file(a.file);return 0
        if a.command=='run':
            raw={k:v for k,v in vars(a).items() if k!='command'}
            # Create output directory as unprivileged user; helper must verify its owner.
            checked=validate_run(raw)
            if checked['output']:
                target=Path(checked['output']).expanduser().absolute()
                if not a.dry_run:
                    target.mkdir(mode=0o700,parents=True,exist_ok=True)
                    if target.is_symlink() or target.stat().st_uid!=os.getuid():
                        raise ValidationError('Output destination must be caller-owned non-symlink directory')
                checked['output']=str(target)
            if a.password and not a.silent:
                print('WARNING: --password is visible in shell history; avoid on shared systems.',file=sys.stderr)
            return privileged('run',checked,silent=a.silent,verbose=a.verbose)
    except (ValidationError,OSError,ValueError) as exc:
        print('CharMiFi validation error: '+sanitize_display(str(exc)),file=sys.stderr)
        return 2
    return 1

if __name__=='__main__':
    sys.exit(main())
