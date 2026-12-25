"""Minimal privileged entrypoint. Not safe to execute from a user-writable checkout."""
from __future__ import annotations
import json
import os
import signal
import sys
import traceback
from .system import require_installed_helper, sanitize_display
from .validation import ValidationError, validate_run
from .runtime import STOP, run_lab, status, teardown, emit_json, now, read_state, atomic_state
from .clients import list_clients
from .validation import subnet, uint, ip_filter
from .dependencies import install_missing


def fail(message:str,exit_code:int=1):
    emit_json({'kind':'ERROR','component':'HELPER','message':sanitize_display(message,400),'timestamp':now()})
    return exit_code


def main():
    try:
        if os.geteuid()!=0:
            return fail('Helper must be started through sudo',2)
        require_installed_helper()
        if len(sys.argv)!=2 or sys.argv[1] not in ('run','status','teardown','install','clients','firewall-add','firewall-list','firewall-remove'):
            return fail('Unsupported privileged operation',2)
        content=sys.stdin.readline(16_385)
        if len(content)>16_384 or not content.endswith('\n'):
            return fail('Invalid or oversized request',2)
        request=json.loads(content)
        if type(request) is not dict:
            return fail('Invalid request schema',2)
        operation=sys.argv[1]
        def stopper(signum,frame):STOP.set()
        signal.signal(signal.SIGTERM,stopper)
        signal.signal(signal.SIGINT,stopper)
        if operation=='run':
            validate_run(request)
            run_lab(request)
        elif operation=='status':
            if request:return fail('status does not accept arguments',2)
            status()
        elif operation=='teardown':
            if request:return fail('teardown does not accept arguments',2)
            teardown()
        elif operation=='clients':
            if request:return fail('clients does not accept arguments',2)
            current=read_state()
            if not current:return fail('No active session',2)
            emit_json({'kind':'EVENT','component':'CLIENTS','message':'Associated stations','clients':list_clients(current['ap'],current['session']),'timestamp':now()})
        elif operation=='firewall-list':
            if request:return fail('firewall-list does not accept arguments',2)
            current=read_state()
            if not current:return fail('No active session',2)
            emit_json({'kind':'EVENT','component':'FIREWALL','message':'Session rules','rules':current.get('rules',[]),'timestamp':now()})
        elif operation in ('firewall-add','firewall-remove'):
            import secrets
            from .system import cmd
            current=read_state()
            if not current:return fail('No active session',2)
            rules=current.setdefault('rules',[])
            if operation=='firewall-add':
                if set(request)!={'src','dst','proto','dport','action'}:
                    return fail('Invalid firewall rule fields',2)
                src=ip_filter(request['src']);dst=ip_filter(request['dst'])
                import ipaddress
                if src is None or not ipaddress.ip_network(src).subnet_of(ipaddress.ip_network(current['network'])):
                    return fail('Source must be inside the lab subnet',2)
                if dst is None:return fail('Destination required',2)
                if request['proto'] not in ('tcp','udp') or request['action'] not in ('allow','drop'):
                    return fail('Only TCP/UDP allow/drop supported',2)
                port=uint(request['dport'],'dport',1,65535)
                rule={'id':secrets.token_hex(4),'src':src,'dst':dst,'proto':request['proto'],'dport':port,'action':request['action']}
                args=['-w','-I','CHARMIFI_FORWARD','1','-i',current['ap'],'-o',current['wan'],
                      '-s',src,'-d',dst,'-p',rule['proto'],'--dport',str(port),
                      '-j','ACCEPT' if rule['action']=='allow' else 'DROP']
                result=cmd('iptables',args,check=False)
                if result.returncode:return fail('Firewall rule failed: '+result.stderr,1)
                rules.append(rule);atomic_state(current)
                emit_json({'kind':'EVENT','component':'FIREWALL','message':'Rule added: '+rule['id'],'timestamp':now()})
            else:
                if set(request)!={'id'} or type(request.get('id')) is not str or len(request['id'])!=8 or any(c not in '0123456789abcdef' for c in request['id']):
                    return fail('Invalid rule ID',2)
                rule=next((r for r in rules if r.get('id')==request['id']),None)
                if not rule:return fail('Rule not found',2)
                args=['-w','-D','CHARMIFI_FORWARD','-i',current['ap'],'-o',current['wan'],
                      '-s',rule['src'],'-d',rule['dst'],'-p',rule['proto'],'--dport',str(rule['dport']),
                      '-j','ACCEPT' if rule['action']=='allow' else 'DROP']
                result=cmd('iptables',args,check=False)
                if result.returncode:return fail('Rule removal failed',1)
                rules.remove(rule);atomic_state(current)
                emit_json({'kind':'EVENT','component':'FIREWALL','message':'Rule removed','timestamp':now()})
        else:
            if set(request)!={'with_mitm'} or type(request['with_mitm']) is not bool:
                return fail('Invalid install request',2)
            installed=install_missing(request['with_mitm'])
            emit_json({'kind':'EVENT','component':'DEPENDENCIES','message':'Installed: '+', '.join(installed),'timestamp':now()})
        return 0
    except (ValidationError,ValueError,KeyError,TypeError,RuntimeError,OSError) as exc:
        return fail(type(exc).__name__+': '+str(exc))
    except Exception as exc:
        # Never print raw stack traces to a normal user's terminal from root process.
        return fail('Unexpected '+type(exc).__name__+': '+str(exc))

if __name__=='__main__':
    sys.exit(main())
