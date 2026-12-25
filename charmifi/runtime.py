"""Privileged lab lifecycle. All inputs arrive through the validated helper schema."""
from __future__ import annotations
import json
import os
import pwd
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .capture import Capture, bpf_for_client
from .diagnostics import analyze, interpret_dhcp
from .discovery import choose_interfaces, interfaces, os_identity, shell_read, locate, default_wan
from .firewall import Firewall, cleanup_from_state
from .system import DEFAULT_ENV, cmd, create_output_file, find_binary, safe_output_directory, sanitize_display
from .validation import ValidationError, network_plan, validate_run, interface, subnet

RUN_DIR=Path('/run/charmifi')
STATE=RUN_DIR/'active.json'
STOP=threading.Event()


def emit_json(item: dict):
    print(json.dumps(item,ensure_ascii=True,separators=(',',':')),flush=True)


def proc_start_ticks(pid: int) -> str | None:
    try:
        # /proc/PID/stat field 22, after the closing parenthesis of comm.
        data=Path(f'/proc/{pid}/stat').read_text()
        return data[data.rfind(')')+2:].split()[19]
    except (OSError, IndexError):
        return None

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def atomic_state(obj:dict):
    RUN_DIR.mkdir(mode=0o711,parents=True,exist_ok=True)
    RUN_DIR.chmod(0o711)
    tmp=RUN_DIR/('state-'+secrets.token_hex(8)+'.tmp')
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        os.write(fd,json.dumps(obj,sort_keys=True).encode());os.fsync(fd)
    finally:os.close(fd)
    os.replace(tmp,STATE)


def read_state() -> dict|None:
    if not STATE.exists():return None
    if STATE.is_symlink() or STATE.stat().st_uid != 0:return None
    try:
        obj=json.loads(STATE.read_text())
        if type(obj) is not dict or not {'ap','wan','network','ip_forward_before','session'} <= obj.keys():return None
        interface(obj['ap']);interface(obj['wan']);subnet(obj['network'])
        if obj['ap'] == obj['wan'] or obj['ip_forward_before'] not in ('0','1'):
            return None
        return obj
    except (OSError, ValueError, KeyError, TypeError):return None


def tracked_process(pid:int, label:str) -> dict:
    return {'pid':pid,'start_ticks':proc_start_ticks(pid),'label':label}

def stop_tracked_process(record:dict) -> bool:
    pid=record.get('pid')
    if type(pid) is not int or pid<=1 or record.get('start_ticks')!=proc_start_ticks(pid):
        return False
    try:
        argv=Path(f'/proc/{pid}/cmdline').read_bytes().replace(b'\x00',b' ').decode(errors='replace')
        if record.get('label') not in argv:
            return False
        os.kill(pid,signal.SIGTERM)
        return True
    except (OSError,TypeError):
        return False

def get_uid() -> int:
    try:uid=int(os.environ.get('SUDO_UID',''))
    except ValueError:uid=os.getuid()
    if uid < 1:
        raise ValidationError('Use sudo from an unprivileged user; refusing outputs as root')
    return uid


class Events:
    def __init__(self,caller_uid:int,output:str|None,fmt:str,silent:bool):
        self.caller_uid,self.fmt,self.silent=caller_uid,fmt,silent
        self.lock=threading.RLock()
        self.directory_fd=None
        self.events_fd=None
        self.bytes_logged=0
        self.findings=[]
        self.max_event_bytes=100*1024*1024
        self.path=output
        if output:
            self.path,self.directory_fd=safe_output_directory(output,caller_uid)
            # Diagnostics/events are always persisted when --output is set, even for PCAP-only exports.
            self.events_fd=create_output_file(self.directory_fd,'events.jsonl',caller_uid)
        # Even when no --output, a small diagnostic journal is retained under /run/charmifi for troubleshooting.
        self.runtime_fd=None

    def event(self,kind:str,component:str,message:str,**extra):
        obj={'timestamp':now(),'kind':kind,'component':component,'message':sanitize_display(message,2000)}
        for k,v in extra.items():
            if k in ('code','status','rule_id') and type(v) is str:
                obj[k]=sanitize_display(v,128)
        line=(json.dumps(obj,ensure_ascii=True,separators=(',',':'))+'\n').encode()
        with self.lock:
            if self.bytes_logged + len(line)>self.max_event_bytes:
                emit_json({'timestamp':now(),'kind':'ERROR','component':'OUTPUT','message':'Event log size cap reached; stopping session'})
                STOP.set()
                return
            self.bytes_logged+=len(line)
            if self.events_fd is not None:
                os.write(self.events_fd,line)
            if self.runtime_fd is not None:
                os.write(self.runtime_fd,line)
            # CLI renders/suppresses based on --silent; never write untrusted output directly.
            emit_json(obj)
            if kind in ('EVENT','ERROR','DIAG'):
                for finding in analyze(message):
                    if len(self.findings)<1000:self.findings.append({'timestamp':now(),**finding})
                    d={'timestamp':now(),'kind':'DIAG','component':'RULE','message':finding['reason'], 'code':finding['code']}
                    data=(json.dumps(d,ensure_ascii=True)+'\n').encode()
                    if self.events_fd is not None:os.write(self.events_fd,data)
                    if self.runtime_fd is not None:os.write(self.runtime_fd,data)
                    emit_json(d)

    def file(self,name:str)->int|None:
        if self.directory_fd is None:return None
        return create_output_file(self.directory_fd,name,self.caller_uid)

    def close(self):
        for key in ('events_fd','runtime_fd','directory_fd'):
            fd=getattr(self,key)
            if fd is not None:
                os.close(fd);setattr(self,key,None)


class ManagedProcess:
    def __init__(self,name:str,command:list[str],events:Events,*,user:int|None=None,group:int|None=None,environment:dict|None=None):
        self.name,self.command,self.events=name,command,events
        self.user,self.group,self.environment=user,group,environment or DEFAULT_ENV
        self.proc=None
        self.thread=None

    def start(self):
        kwargs={'stdout':subprocess.PIPE,'stderr':subprocess.STDOUT, 'text':True,'bufsize':1,
                'start_new_session':True,'env':self.environment,'stdin':subprocess.DEVNULL}
        if self.user is not None:
            kwargs['user']=self.user;kwargs['group']=self.group
        self.proc=subprocess.Popen(self.command,**kwargs)
        def consume():
            for line in self.proc.stdout:
                text=sanitize_display(line.strip(),1000)
                if text:
                    kind='MITM' if self.name=='mitmdump' else 'EVENT' if any(s in text for s in ('AP-ENABLED','AP-DISABLED','DHCP','error','Error','failed')) else 'DEBUG'
                    self.events.event(kind,self.name.upper(),text)
                    if self.name=='dnsmasq':
                        label=interpret_dhcp(text)
                        if label:self.events.event('EVENT','DHCP',label)
        self.thread=threading.Thread(target=consume,daemon=True)
        self.thread.start()
        self.events.event('EVENT',self.name.upper(),f'process started pid={self.proc.pid}')
        return self

    def running(self):return self.proc is not None and self.proc.poll() is None

    def stop(self):
        if self.running():
            self.proc.terminate()
            try:self.proc.wait(timeout=4)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait()
        if self.thread:self.thread.join(timeout=2)


def nm_managed(iface:str)->str|None:
    if not locate('nmcli'):return None
    r=cmd('nmcli',['-g','GENERAL.NM-MANAGED','device','show',iface],check=False)
    x=r.stdout.strip().lower()
    return x if x in ('yes','no') else None


def start_mitmdump(events:Events,caller_uid:int,output:bool,verbose:bool,listen_ip:str)->ManagedProcess:
    exe=find_binary('mitmdump')
    pw=pwd.getpwuid(caller_uid)
    # Store CA and mitmproxy generated keys only in the caller-owned, private profile directory.
    home=Path(pw.pw_dir)
    profile=home/'.charmifi-mitmproxy'
    # Never write user-provided scripts nor run user-provided options under root.
    if profile.is_symlink():raise ValidationError('Refusing symlinked mitmproxy profile')
    if not profile.exists():
        profile.mkdir(mode=0o700,exist_ok=False)
        os.chown(profile,caller_uid,pw.pw_gid)
    if profile.stat().st_uid!=caller_uid or profile.stat().st_mode&0o077:
        raise ValidationError('Mitmproxy profile must be caller-owned and mode 0700')
    env={**DEFAULT_ENV, 'HOME':str(home),'MITMPROXY_HOME':str(profile)}
    # Explicit transparent proxy with ordinary lab CA. Never use the native compromised-eMudhra signing option.
    argv=[exe,'--mode','transparent','--listen-host',listen_ip,'--listen-port','8080',
          '--showhost','--set','confdir='+str(profile),'--set','flow_detail='+('2' if verbose else '1')]
    if output:
        # mitmdump drops privileges to caller before writing flows; file path was created by Events as exclusive file.
        # Using the user-owned file target makes it inaccessible to other local users.
        flow_path=str(events.path/'flows.mitm')
        fd=events.file('flows.mitm')
        if fd is None:raise RuntimeError('Output directory unavailable')
        os.close(fd)
        argv.extend(['-w',flow_path])
        if events.fmt in ('json','both'):
            fd=events.file('flows.jsonl')
            if fd is None:raise RuntimeError('Flow JSON unavailable')
            os.close(fd)
            env['CHARMIFI_MITM_JSON']=str(events.path/'flows.jsonl')
            argv.extend(['-s','/opt/charmifi/app/charmifi/addons/flows_json.py'])
    return ManagedProcess('mitmdump',argv,events,user=caller_uid,group=pw.pw_gid,environment=env).start()


def run_lab(raw:dict):
    d=validate_run(raw)
    uid=get_uid()
    if STATE.exists():
        raise RuntimeError('An active/stale CharMiFi session exists. Run charmifi teardown first.')
    if d.get('dry_run'):
        ap,wan=choose_interfaces(d['ap_iface'],d['wan_iface'],d['topology'])
        info={'flavor':d['flavor'],'topology':d['topology'],'ap':ap,'wan':wan,
              'plan':network_plan(d['network']).__dict__,'capture':d['capture'] or bool(d['output'] and d['format'] in ('pcap','both')),
              'mitm':bool(d['emudhra'])}
        emit_json({'kind':'EVENT','component':'PLAN','timestamp':now(),'message':'dry-run only','plan':info})
        return
    ap,wan=choose_interfaces(d['ap_iface'],d['wan_iface'],d['topology'])
    plan=network_plan(d['network'])
    # Confirm that lab subnet does not overlap any other interface, including WAN.
    import ipaddress
    for iface in interfaces():
        if iface['name'] == ap:continue
        for addr in iface['ipv4']:
            if ipaddress.ip_network(addr,strict=False).overlaps(ipaddress.ip_network(d['network'])):
                raise RuntimeError(f'Lab subnet overlaps {iface["name"]}: {addr}')
    if d['password'] is None:
        d['password']=secrets.token_urlsafe(18)
    # Do not write WPA password to events, CLI or JSON exports.
    events=Events(uid,d.get('output'),d['format'],d.get('silent',False))
    sess='lab-'+secrets.token_hex(5)
    RUN_DIR.mkdir(mode=0o711,parents=True,exist_ok=True)
    RUN_DIR.chmod(0o711)
    private=RUN_DIR/sess
    private.mkdir(mode=0o711,parents=True,exist_ok=False)
    events.runtime_fd=os.open(private/'events.jsonl',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    previous_forward=Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()
    before_nm=nm_managed(ap)
    initial_ips=next((i['ipv4'] for i in interfaces() if i['name']==ap),[])
    gateway_added=f'{plan.gateway}/{plan.network.split("/")[1]}' not in initial_ips
    state={'session':sess,'ap':ap,'wan':wan,'network':plan.network,'gateway':plan.gateway,
           'emudhra':bool(d['emudhra']),'ip_forward_before':previous_forward,
           'nm_before':before_nm,'gateway_added':gateway_added,'start':now(), 'uid':uid, 'controller_pid':os.getpid(), 'controller_start_ticks':proc_start_ticks(os.getpid())}
    processes=[]
    firewall=None
    capture=None
    changes={'nm':False,'gateway':False,'forwarding':False}
    try:
        # Core binaries must pass origin checks before any system change.
        for name in ('ip','iw','hostapd','dnsmasq','iptables'):
            find_binary(name)
        if d.get('capture') or d.get('output'):
            find_binary('tcpdump')
        if d['emudhra']:
            find_binary('mitmdump')
        events.event('EVENT','PLAN',f'AP={ap} WAN={wan} network={plan.network}; SSID={d["ssid"]}')
        if d['ssid']=='CHARMIFI-LAB':
            events.event('EVENT','SECURITY','Default lab password is CHARMIFI-TEST-ONLY!; change it for any shared environment')
        if before_nm == 'yes':
            r=cmd('nmcli',['device','set',ap,'managed','no'])
            if r.returncode:raise RuntimeError('Could not release AP interface from NetworkManager')
            changes['nm']=True
        r=cmd('ip',['link','set',ap,'down'])
        if r.returncode:raise RuntimeError(r.stderr)
        if gateway_added:
            r=cmd('ip',['addr','add',f'{plan.gateway}/{plan.network.split("/")[1]}','dev',ap])
            if r.returncode:raise RuntimeError(r.stderr)
            changes['gateway']=True
        r=cmd('ip',['link','set',ap,'up'])
        if r.returncode:raise RuntimeError(r.stderr)
        # hostapd accepts SSID hex in ssid2; avoids config-line injection.
        host_cfg=(f'interface={ap}\ndriver=nl80211\nssid2={d["ssid"].encode().hex()}\n'
                  f'hw_mode=g\nchannel={d["channel"]}\ncountry_code={d["country"]}\n'
                  'ieee80211d=1\nauth_algs=1\nwpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\n'
                  f'wpa_passphrase={d["password"]}\n')
        hc=private/'hostapd.conf';hc.write_text(host_cfg);hc.chmod(0o600)
        host=ManagedProcess('hostapd',[find_binary('hostapd'),str(hc)],events).start();processes.append(host)
        time.sleep(1.5)
        if not host.running():raise RuntimeError('hostapd exited before AP-ENABLED')
        iwinfo=shell_read([find_binary('iw'),'dev',ap,'info'])
        if not re.search(r'^\s*type AP\s*$',iwinfo,re.M):
            raise RuntimeError('hostapd started but Wi-Fi interface is not in AP mode')
        events.event('EVENT','AP',f'AP ready; SSID={d["ssid"]} / gateway={plan.gateway}')
        # Leases file is owned by dnsmasq user; chmods keep config and session state private.
        lease=private/'leases'
        lease.touch(mode=0o600,exist_ok=False)
        import pwd as _pwd
        try:dhcpuid=_pwd.getpwnam('dnsmasq').pw_uid
        except KeyError:dhcpuid=_pwd.getpwnam('nobody').pw_uid
        os.chown(lease,dhcpuid,-1)
        private.chmod(0o711)  # traverse-only for dnsmasq lease access, not directory listing
        dns_cfg=(f'interface={ap}\nbind-interfaces\nexcept-interface=lo\n'
                 f'dhcp-range={plan.dhcp_first},{plan.dhcp_last},12h\n'
                 f'dhcp-option=option:router,{plan.gateway}\n'
                 f'dhcp-option=option:dns-server,{plan.gateway}\n'
                 'no-resolv\nserver=1.1.1.1\nlog-dhcp\n'
                 f'dhcp-leasefile={lease}\n')
        dc=private/'dnsmasq.conf';dc.write_text(dns_cfg);dc.chmod(0o600)
        dns=ManagedProcess('dnsmasq',[find_binary('dnsmasq'),'--no-daemon','--conf-file='+str(dc)],events).start();processes.append(dns)
        time.sleep(0.7)
        if not dns.running():raise RuntimeError('dnsmasq stopped during startup')
        Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n');changes['forwarding']=True
        firewall=Firewall(ap,wan,plan.network,d['emudhra']);firewall.setup()
        state['processes']=[tracked_process(p.proc.pid,p.name) for p in processes if p.proc]
        atomic_state(state)
        events.event('EVENT','NETWORK',f'DHCP={plan.dhcp_first}-{plan.dhcp_last} NAT={ap}->{wan}')
        if d.get('capture') or d.get('output'):
            fd=events.file('capture.pcap') if d['format'] in ('pcap','both') and d.get('output') else None
            capture=Capture(ap,bpf_for_client(plan.network,d['src'],d['dst'],d.get('port')),events.event,fd)
            capture.start()
        if d['emudhra']:
            mitm=start_mitmdump(events,uid,bool(d.get('output')),d.get('verbose',False),plan.gateway)
            processes.append(mitm)
            time.sleep(0.8)
            if not mitm.running():raise RuntimeError('mitmdump exited during startup')
            events.event('EVENT','MITM','Transparent mitmdump active on TCP 80/443; TLS decryption requires an explicitly trusted lab CA; no compromised CA key is used')
        state['processes']=[tracked_process(p.proc.pid,p.name) for p in processes if p.proc]
        if capture and capture.proc:
            state['processes'].append(tracked_process(capture.proc.pid,'tcpdump'))
        if capture and capture.decoder:
            state['processes'].append(tracked_process(capture.decoder.pid,'tcpdump'))
        atomic_state(state)
        events.event('EVENT','CHARMIFI',f'Running session {sess}; Ctrl+C to stop')
        failures={}
        health_flags=set()
        while not STOP.wait(2):
            if not d.get('watch',True):
                # Even without active recovery, foreground CLI remains until stopped.
                continue
            current=next((i for i in interfaces() if i['name']==ap),None)
            if current is None:
                if 'AP_MISSING' not in health_flags:
                    events.event('ERROR','HEALTH','AP_MISSING: interface disappeared (possible USB reset)')
                    health_flags.add('AP_MISSING')
                # Recovering a missing USB interface requires manual intervention in alpha.
                STOP.set();continue
            expected=f'{plan.gateway}/{plan.network.split("/")[1]}'
            if expected not in current['ipv4']:
                if 'AP_IP_MISSING' not in health_flags:
                    events.event('ERROR','HEALTH','AP_IP_MISSING: gateway address disappeared')
                    health_flags.add('AP_IP_MISSING')
                if d['recovery']=='safe':
                    r=cmd('ip',['addr','add',expected,'dev',ap],check=False)
                    if r.returncode==0:
                        events.event('EVENT','RECOVERY',f'Reapplied AP address {expected}')
                        for p in processes:
                            if p.name=='dnsmasq':p.stop();p.start()
                        health_flags.discard('AP_IP_MISSING')
            else:health_flags.discard('AP_IP_MISSING')
            if default_wan()!=wan:
                if 'WAN_CHANGED' not in health_flags:
                    events.event('ERROR','HEALTH','WAN_CHANGED: default route no longer uses designated WAN')
                    health_flags.add('WAN_CHANGED')
            else:health_flags.discard('WAN_CHANGED')
            if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()!='1':
                if 'FORWARDING_DISABLED' not in health_flags:
                    events.event('ERROR','HEALTH','FORWARDING_DISABLED: IPv4 forwarding turned off')
                    health_flags.add('FORWARDING_DISABLED')
                if d['recovery']=='safe':
                    Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
                    events.event('EVENT','RECOVERY','Restored IPv4 forwarding')
                    health_flags.discard('FORWARDING_DISABLED')
            if capture and capture.proc and capture.proc.poll() is not None:
                events.event('ERROR','CAPTURE','tcpdump stopped unexpectedly')
                STOP.set();continue
            iw_mode=shell_read([find_binary('iw'),'dev',ap,'info'])
            if not re.search(r'^\s*type AP\s*$',iw_mode,re.M):
                if 'AP_MODE_LOST' not in health_flags:
                    events.event('ERROR','HEALTH','AP_MODE_LOST: adapter no longer reports AP mode')
                    health_flags.add('AP_MODE_LOST')
            else:health_flags.discard('AP_MODE_LOST')
            for p in list(processes):
                if p.running():continue
                events.event('ERROR',p.name.upper(),f'Process exited status={p.proc.returncode}')
                if d['recovery']=='none' or p.name not in ('hostapd','dnsmasq'):
                    STOP.set();break
                failures[p.name]=failures.get(p.name,0)+1
                if failures[p.name]>3:
                    events.event('ERROR','RECOVERY',f'Circuit breaker: {p.name} restarted too many times')
                    STOP.set();break
                if p.name=='dnsmasq':
                    # Repair only CharMiFi-owned address; never modify WAN.
                    info=next((i['ipv4'] for i in interfaces() if i['name']==ap),[])
                    addr=f'{plan.gateway}/{plan.network.split("/")[1]}'
                    if addr not in info:
                        cmd('ip',['addr','add',addr,'dev',ap],check=True)
                    p.start()
                    events.event('EVENT','RECOVERY','dnsmasq restarted')
                elif p.name=='hostapd':
                    p.start()
                    events.event('EVENT','RECOVERY','hostapd restarted')
    finally:
        events.event('EVENT','CHARMIFI','Stopping and restoring network state')
        if capture:capture.stop()
        if d.get('output') and d['format'] in ('json','both'):
            try:
                from .clients import list_clients
                fd=events.file('clients.json')
                if fd is not None:
                    os.write(fd,json.dumps(list_clients(ap,sess),indent=2).encode());os.close(fd)
            except (OSError,ValidationError):pass
        for p in reversed(processes):p.stop()
        if firewall:firewall.teardown()
        if changes['forwarding']:Path('/proc/sys/net/ipv4/ip_forward').write_text(previous_forward+'\n')
        if changes['gateway']:
            cmd('ip',['addr','del',f'{plan.gateway}/{plan.network.split("/")[1]}','dev',ap],check=False)
        if changes['nm']:
            cmd('nmcli',['device','set',ap,'managed','yes'],check=False)
        if STATE.exists():STATE.unlink()
        if d.get('output') and d['format'] in ('json','both'):
            findings_fd=events.file('findings.json')
            if findings_fd is not None:
                os.write(findings_fd,json.dumps(events.findings,indent=2).encode());os.close(findings_fd)
            fd=events.file('session.json')
            if fd is not None:
                os.write(fd,json.dumps({**state,'end':now(),'app':'CharMiFi','format_version':'1.0'},indent=2).encode())
                os.close(fd)
        # Password-bearing hostapd config is not left lying around.
        try:hc.unlink(missing_ok=True)
        except UnboundLocalError:pass
        # Delete service configuration files and private runtime files after session ends.
        try:dc.unlink(missing_ok=True)
        except UnboundLocalError:pass
        events.close()


def status():
    s=read_state()
    emit_json({'kind':'EVENT','component':'STATUS','message':'active' if s else 'stopped',
               'timestamp':now(),'state':s or {},'platform':os_identity()})


def teardown():
    s=read_state()
    if not s:
        emit_json({'kind':'EVENT','component':'TEARDOWN','message':'No active session','timestamp':now()})
        return
    # Kill only the recorded root-owned session controller, not arbitrary hostapd/dnsmasq PIDs.
    pid=s.get('controller_pid')
    if type(pid) is int and pid>1 and proc_start_ticks(pid)==s.get('controller_start_ticks'):
        try:os.kill(pid,signal.SIGTERM)
        except ProcessLookupError:pass
        for _ in range(40):
            if not STATE.exists():return
            time.sleep(0.2)
        raise RuntimeError('Controller still active; refusing concurrent teardown. Stop the run session first.')
    for record in s.get('processes',[]):
        if type(record) is dict:stop_tracked_process(record)
    cleanup_from_state(s)
    session_name=s.get('session','')
    if type(session_name) is str and re.fullmatch(r'lab-[0-9a-f]{10}',session_name):
        for base in ('hostapd.conf','dnsmasq.conf'):
            (RUN_DIR/session_name/base).unlink(missing_ok=True)
    try:Path('/proc/sys/net/ipv4/ip_forward').write_text(s['ip_forward_before']+'\n')
    except OSError:pass
    if s.get('gateway_added'):
        cmd('ip',['addr','del',f'{s["gateway"]}/{s["network"].split("/")[1]}','dev',s['ap']],check=False)
    if s.get('nm_before')=='yes':cmd('nmcli',['device','set',s['ap'],'managed','yes'],check=False)
    STATE.unlink(missing_ok=True)
    emit_json({'kind':'EVENT','component':'TEARDOWN','message':'Detached recorded network rules','timestamp':now()})
