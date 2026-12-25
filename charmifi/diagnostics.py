"""Rules-only diagnostics: deterministic and explainable."""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict

@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    reason: str
    action: str

RULES=[
    ("AP_MODE_UNSUPPORTED", r"Operation not supported \(-95\)|Could not configure driver mode", "ERROR", "Driver did not enter AP mode", "Check PHY AP capability and driver"),
    ("AP_CHANNEL_BUSY",r"Device or resource busy|Failed to set channel.*-16", "ERROR", "Channel or interface unavailable", "Check concurrent network management and channel restrictions"),
    ("AP_DISABLED", r"AP-DISABLED", "ERROR", "hostapd reports disabled AP", "Review hostapd and kernel logs"),
    ("DHCP_INTERFACE_MISSING", r"unknown interface", "ERROR", "dnsmasq could not bind AP interface", "Confirm AP interface name, address and USB events"),
    ("DHCP_BIND_CONFLICT", r"failed to create listening socket|address already in use", "ERROR", "DHCP or DNS port conflict", "Check other DNS/DHCP services"),
    ("DHCP_NO_RANGE", r"no address range available", "ERROR", "No matching DHCP range", "Check AP IP and DHCP subnet"),
    ("USB_DISCONNECTED",r"USB disconnect|USB device reset", "WARN", "Possible USB device change", "Correlate with AP interface disappearance"),
]
COMPILED=[(code,re.compile(pattern,re.I),severity,reason,action) for code,pattern,severity,reason,action in RULES]


def analyze(line: str) -> list[dict]:
    return [asdict(Finding(code,sev,reason,action)) for code,pat,sev,reason,action in COMPILED if pat.search(line[:4096])]


def interpret_dhcp(line: str) -> str | None:
    for e in ("DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPACK", "DHCPNAK"):
        if e in line.upper():
            return e
    return None
