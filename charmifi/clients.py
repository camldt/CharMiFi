"""Associate read-only station observations and dnsmasq leases."""
from __future__ import annotations
import re
from pathlib import Path
from .system import cmd

MAC=re.compile(r'^Station\s+([0-9a-f:]{17})',re.I)
IP_RE=re.compile(r'^\d+(?:\.\d+){3}$')


def parse_stations(text:str)->list[dict]:
    result=[]
    current=None
    for line in text.splitlines():
        m=MAC.match(line)
        if m:
            current={'mac':m.group(1).lower(),'signal_dbm':None,'connected_seconds':None}
            result.append(current)
        elif current:
            m=re.search(r'signal:\s*(-?\d+)\s*dBm',line)
            if m:current['signal_dbm']=int(m.group(1))
            m=re.search(r'connected time:\s*(\d+)\s*seconds',line)
            if m:current['connected_seconds']=int(m.group(1))
    return result[:256]


def parse_leases(text:str)->dict[str,dict]:
    leases={}
    for line in text.splitlines()[:1024]:
        parts=line.split()
        if len(parts)>=4 and MAC.fullmatch('Station '+parts[1]) and IP_RE.fullmatch(parts[2]):
            leases[parts[1].lower()]={'ip':parts[2],'hostname':parts[3][:100]}
    return leases


def list_clients(ap:str,session:str)->list[dict]:
    result=cmd('iw',['dev',ap,'station','dump'],check=False)
    stations=parse_stations(result.stdout)
    lease_file=Path('/run/charmifi')/session/'leases'
    try:leases=parse_leases(lease_file.read_text())
    except (OSError,UnicodeError):leases={}
    for entry in stations:
        entry.update(leases.get(entry['mac'],{}))
    return stations
