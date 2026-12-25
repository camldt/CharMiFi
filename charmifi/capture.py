"""Stream PCAP from tcpdump to a caller-owned fd and live tcpdump decoder."""
from __future__ import annotations
import os
import subprocess
import threading
from .system import find_binary, DEFAULT_ENV


def bpf_for_client(net: str, src: str | None, dst: str | None, port: int | None) -> list[str]:
    # No arbitrary user BPF reaches a privileged subprocess.
    fragments=[f"net {net}"]
    if src:
        fragments.append(f"src net {src}")
    if dst:
        fragments.append(f"dst net {dst}")
    if port:
        fragments.append(f"port {port}")
    return [" and ".join(f"({p})" for p in fragments)]


class Capture:
    def __init__(self, iface: str, bpf: list[str], emit, file_fd: int | None):
        self.iface,self.bpf,self.emit,self.fd=iface,bpf,emit,file_fd
        self.proc=None
        self.decoder=None
        self.worker=None
        self.reader=None
        self._stopped=False
        self.total_bytes=0
        self.max_bytes=512*1024*1024

    def start(self):
        tcpdump=find_binary("tcpdump")
        self.proc=subprocess.Popen([tcpdump,"-U","-s","0","-i",self.iface,"-w","-",*self.bpf],
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=DEFAULT_ENV,
                                   start_new_session=True,bufsize=0)
        # A second tcpdump decodes the same byte stream; no duplicated network capture.
        self.decoder=subprocess.Popen([tcpdump,"-l","-n","-tttt","-r","-"],
                                      stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                      env=DEFAULT_ENV,bufsize=0)
        def pump():
            try:
                while True:
                    part=self.proc.stdout.read(65536)
                    if not part:
                        break
                    self.total_bytes+=len(part)
                    if self.fd is not None:
                        if self.total_bytes>self.max_bytes:
                            self.emit('ERROR','CAPTURE','PCAP reached 512 MiB safety cap; stopping')
                            self.proc.terminate()
                            break
                        view=memoryview(part)
                        while view:
                            n=os.write(self.fd,view)
                            view=view[n:]
                    try:
                        if self.decoder.stdin:
                            self.decoder.stdin.write(part)
                            self.decoder.stdin.flush()
                    except (BrokenPipeError, OSError):
                        break
            except OSError as exc:
                self.emit("ERROR","CAPTURE",f"pcap stream error: {exc}")
            finally:
                if self.decoder and self.decoder.stdin:
                    try:self.decoder.stdin.close()
                    except OSError:pass
        def read_lines():
            if self.decoder and self.decoder.stdout:
                for line in self.decoder.stdout:
                    self.emit("TRAFFIC","NET",line.decode("utf-8",errors="replace").strip())
        self.worker=threading.Thread(target=pump,daemon=True)
        self.reader=threading.Thread(target=read_lines,daemon=True)
        self.worker.start();self.reader.start()
        self.emit("EVENT","CAPTURE",f"tcpdump started: {self.iface}, filter={self.bpf[0]}")

    def stop(self):
        for proc in (self.proc,self.decoder):
            if proc and proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        if self.worker:
            self.worker.join(timeout=3)
        if self.reader:
            self.reader.join(timeout=2)
        if self.fd is not None:
            os.close(self.fd)
            self.fd=None
