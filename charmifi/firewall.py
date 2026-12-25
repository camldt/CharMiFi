"""Session-scoped iptables operations, explicit undo and no global flush."""
from __future__ import annotations
from .system import cmd

CHAINS={"filter":("INPUT", "FORWARD"), "nat":("POSTROUTING", "PREROUTING")}

class Firewall:
    def __init__(self, iface: str, wan: str, network: str, mitm: bool):
        self.iface,self.wan,self.network,self.mitm=iface,wan,network,mitm
        self.jumps=[]
        self.created=[]

    def call(self, table: str, *args: str, check=True):
        r=cmd("iptables",["-w","-t",table,*args],check=check)
        if check and r.returncode:
            raise RuntimeError(f"iptables {table} {args[0]} failed: {r.stderr[:300]}")
        return r

    def chain(self, table: str, name: str):
        self.call(table,"-N",name)
        self.created.append((table,name))

    def hook(self, table: str, parent: str, rule: list[str]):
        self.call(table,"-I",parent,"1",*rule)
        self.jumps.append((table,parent,rule))

    def setup(self):
        try:
            self.chain("filter","CHARMIFI_INPUT")
            self.chain("filter","CHARMIFI_FORWARD")
            self.chain("nat","CHARMIFI_NAT")
            self.hook("filter","INPUT",["-i",self.iface,"-j","CHARMIFI_INPUT"])
            self.hook("filter","FORWARD",["-i",self.iface,"-j","CHARMIFI_FORWARD"])
            self.hook("filter","FORWARD",["-i",self.wan,"-o",self.iface,"-j","CHARMIFI_FORWARD"])
            self.hook("nat","POSTROUTING",["-s",self.network,"-o",self.wan,"-j","CHARMIFI_NAT"])
            self.call("filter","-A","CHARMIFI_INPUT","-p","udp","--dport","67","-j","ACCEPT")
            self.call("filter","-A","CHARMIFI_INPUT","-p","udp","--dport","53","-j","ACCEPT")
            self.call("filter","-A","CHARMIFI_INPUT","-p","tcp","--dport","53","-j","ACCEPT")
            if self.mitm:
                self.call("filter","-A","CHARMIFI_INPUT","-p","tcp","--dport","8080","-j","ACCEPT")
            self.call("filter","-A","CHARMIFI_FORWARD","-i",self.iface,"-o",self.wan,"-s",self.network,"-j","ACCEPT")
            self.call("filter","-A","CHARMIFI_FORWARD","-i",self.wan,"-o",self.iface,"-m","conntrack","--ctstate","RELATED,ESTABLISHED","-j","ACCEPT")
            self.call("nat","-A","CHARMIFI_NAT","-s",self.network,"-o",self.wan,"-j","MASQUERADE")
            if self.mitm:
                self.chain("nat","CHARMIFI_MITM")
                self.hook("nat","PREROUTING",["-i",self.iface,"-s",self.network,"-j","CHARMIFI_MITM"])
                for port in ("80","443"):
                    self.call("nat","-A","CHARMIFI_MITM","-p","tcp","--dport",port,"-j","REDIRECT","--to-ports","8080")
        except Exception:
            self.teardown()
            raise

    def teardown(self):
        # Only exact hooks and named chains belong to CharMiFi. Never flush a built-in chain.
        for table,parent,rule in reversed(self.jumps):
            self.call(table,"-D",parent,*rule,check=False)
        self.jumps.clear()
        for table,name in reversed(self.created):
            self.call(table,"-F",name,check=False)
            self.call(table,"-X",name,check=False)
        self.created.clear()

    def counters(self) -> str:
        results=[]
        for table,name in self.created:
            r=self.call(table,"-nvxL",name,check=False)
            results.append(f"{table}/{name}: {r.stdout[:400]}")
        return '\n'.join(results)


def cleanup_from_state(d: dict):
    """Exact known session rules; never use stored arbitrary action lists."""
    fw=Firewall(d["ap"],d["wan"],d["network"],d.get("emudhra",False))
    # Recover the known fixed rules, even if no longer attached to the original process.
    fw.created=[("filter","CHARMIFI_INPUT"),("filter","CHARMIFI_FORWARD"),("nat","CHARMIFI_NAT")]
    fw.jumps=[("filter","INPUT",["-i",d["ap"],"-j","CHARMIFI_INPUT"]),
              ("filter","FORWARD",["-i",d["ap"],"-j","CHARMIFI_FORWARD"]),
              ("filter","FORWARD",["-i",d["wan"],"-o",d["ap"],"-j","CHARMIFI_FORWARD"]),
              ("nat","POSTROUTING",["-s",d["network"],"-o",d["wan"],"-j","CHARMIFI_NAT"])]
    if d.get("emudhra"):
        fw.created.append(("nat","CHARMIFI_MITM"))
        fw.jumps.append(("nat","PREROUTING",["-i",d["ap"],"-s",d["network"],"-j","CHARMIFI_MITM"]))
    fw.teardown()
