"""mitmdump addon for deterministic JSONL metadata. Runs as unprivileged user.

This intentionally does not export credentials, headers, URL queries or bodies.
Full HTTP flow payloads are retained in the native .mitm file if requested.
"""
import json
import os
import time
from urllib.parse import urlsplit

PATH=os.environ.get('CHARMIFI_MITM_JSON')


def response(flow):
    if not PATH:
        return
    try:
        req=flow.request
        resp=flow.response
        path=urlsplit(req.pretty_url).path[:512]
        record={
            'timestamp':time.time(), 'type':'http_flow', 'client_ip':str(flow.client_conn.peername[0]) if flow.client_conn.peername else None,
            'host':str(req.host)[:253], 'method':str(req.method)[:16], 'path':path,
            'scheme':str(req.scheme), 'port':int(req.port), 'status':resp.status_code if resp else None,
            'request_bytes':len(req.raw_content or b''),
            'response_bytes':len(resp.raw_content or b'') if resp else None,
        }
        # File is securely pre-created by CharMiFi in a caller-owned directory.
        fd=os.open(PATH,os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:os.write(fd,(json.dumps(record,ensure_ascii=True)+'\n').encode())
        finally:os.close(fd)
    except (OSError,ValueError,TypeError,AttributeError):
        # Parser failures cannot break proxied traffic.
        pass
