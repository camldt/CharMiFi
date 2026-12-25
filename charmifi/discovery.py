"""Read-only system and Wi-Fi discovery. No network changes."""
from __future__ import annotations
import json
import os
import platform
import re
import shutil
from pathlib import Path


def shell_read(args: list[str], timeout=8) -> str:
    import subprocess
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C"})
        return (r.stdout or "")[:100_000]
    except (OSError, subprocess.TimeoutExpired):
        return ""


def locate(name: str) -> str | None:
    for path in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        p = Path(path)/name
        if p.is_file():
            return str(p)
    return None


def os_identity() -> dict:
    data = {}
    p = Path("/etc/os-release")
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.startswith("#"):
                k,v=line.split("=",1)
                data[k] = v.strip().strip('"')[:120]
    virt = shell_read([locate("systemd-detect-virt") or "/usr/bin/systemd-detect-virt"]).strip()
    model = ""
    board = Path("/proc/device-tree/model")
    if board.exists():
        model = board.read_bytes().replace(b"\x00",b"").decode(errors="replace")[:120]
    inferred = "raspberry-pi" if "Raspberry Pi" in model else "kali-vm" if data.get("ID") == "kali" and virt and virt != "none" else "auto"
    return {"os": data.get("PRETTY_NAME", platform.system()), "architecture": platform.machine(),
            "kernel": platform.release(), "virtualization": virt or "unknown", "board": model,
            "suggested_flavor": inferred}


def interfaces() -> list[dict]:
    ip = locate("ip")
    if not ip:
        return []
    try:
        parsed=json.loads(shell_read([ip, "-j", "address", "show"]))
    except (ValueError, TypeError):
        return []
    result=[]
    for obj in parsed:
        name=obj.get("ifname","")
        entry={"name":name,"state":obj.get("operstate"),"mac":obj.get("address"),
               "ipv4":[a.get("local")+"/"+str(a.get("prefixlen")) for a in obj.get("addr_info",[]) if a.get("family")=="inet"],
               "driver": "unknown", "is_wifi":Path("/sys/class/net", name,"phy80211").exists()}
        driver=Path("/sys/class/net", name, "device/driver")
        if driver.exists():
            entry["driver"]=driver.resolve().name
        result.append(entry)
    return result


def ap_supported(iface: str) -> bool:
    """Check only the requested interface's PHY (not another card's modes)."""
    iw=locate("iw")
    if not iw:
        return False
    info=shell_read([iw,"dev",iface,"info"])
    match=re.search(r"\bwiphy\s+(\d+)",info)
    if not match:
        return False
    phy=f"phy{match.group(1)}"
    capabilities=shell_read([iw,"phy",phy,"info"])
    m=re.search(r"Supported interface modes:\s*(.*?)(?:\n\s*(?:Band |valid interface combinations|Software interface modes|HT Capability|Supported commands))",capabilities,re.S|re.I)
    modes=m.group(1) if m else capabilities
    return bool(re.search(r"^\s*\*\s+AP\s*$",modes,re.M))


def default_wan() -> str | None:
    ip=locate("ip")
    if not ip:
        return None
    output=shell_read([ip,"-j","route","show","default"])
    try:
        for item in json.loads(output):
            if item.get("dev"):
                return item["dev"]
    except (TypeError, ValueError):
        pass
    return None


def choose_interfaces(ap: str | None, wan: str | None, topology: str) -> tuple[str,str]:
    devs=interfaces()
    names={d["name"] for d in devs}
    wan=wan or default_wan()
    if not wan or wan not in names:
        raise RuntimeError("No working WAN interface/default route found")
    if not ap:
        candidates=[d["name"] for d in devs if d["is_wifi"] and d["name"] != wan and ap_supported(d["name"])]
        if len(candidates) != 1:
            raise RuntimeError("Cannot unambiguously choose AP: specify --ap-iface (AP-capable Wi-Fi required)")
        ap=candidates[0]
    if ap not in names or ap == wan:
        raise RuntimeError("AP must exist and differ from WAN")
    if not ap_supported(ap):
        raise RuntimeError(f"{ap} does not advertise AP mode with its current driver")
    ap_sys = Path('/sys/class/net',ap,'device').resolve()
    ap_is_usb = 'usb' in [part.lower()[:3] for part in ap_sys.parts]
    if topology == 'rpi-ethernet-wifi' and ap_is_usb:
        raise RuntimeError('Topology rpi-ethernet-wifi requires onboard AP, not USB Wi-Fi')
    if topology == 'rpi-wifi-usb' and not ap_is_usb:
        raise RuntimeError('Topology rpi-wifi-usb requires USB Wi-Fi AP')
    if topology == "rpi-ethernet-wifi" and next((d for d in devs if d["name"]==wan and d["is_wifi"]),None):
        raise RuntimeError("This topology requires Ethernet WAN")
    if topology == "rpi-wifi-usb" and not next((d for d in devs if d["name"]==wan and d["is_wifi"]),None):
        raise RuntimeError("This topology requires Wi-Fi WAN")
    return ap,wan
