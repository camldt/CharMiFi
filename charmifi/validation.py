"""Strict, deterministic validation shared by the CLI and privileged boundary."""
from __future__ import annotations
import ipaddress
import re
from dataclasses import dataclass

class ValidationError(ValueError):
    pass

IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$", re.ASCII)
COUNTRY_RE = re.compile(r"^[A-Z]{2}$", re.ASCII)
ALLOWED_FLAVORS = frozenset(("auto", "kali-vm", "raspberry-pi"))
ALLOWED_TOPOLOGIES = frozenset(("auto", "rpi-ethernet-wifi", "rpi-wifi-usb"))
ALLOWED_FORMATS = frozenset(("pcap", "json", "both"))
ALLOWED_RECOVERY = frozenset(("none", "safe"))


def enum(value: str, allowed: frozenset[str], name: str) -> str:
    if type(value) is not str or value not in allowed:
        raise ValidationError(f"{name}: expected one of {', '.join(sorted(allowed))}")
    return value


def interface(value: str | None) -> str | None:
    if value is None:
        return None
    if type(value) is not str or not IFACE_RE.fullmatch(value) or value in (".", ".."):
        raise ValidationError("Invalid interface name (max 15 ASCII bytes)")
    return value


def subnet(value: str) -> ipaddress.IPv4Network:
    if type(value) is not str or len(value) > 32:
        raise ValidationError("Invalid IPv4 network")
    try:
        n = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValidationError(f"Invalid CIDR: {exc}") from exc
    if not isinstance(n, ipaddress.IPv4Network) or n.prefixlen < 16 or n.prefixlen > 29:
        raise ValidationError("Lab network must be IPv4 with prefix /16 to /29")
    if not n.is_private or n.is_multicast or n.is_link_local or n.is_loopback:
        raise ValidationError("Lab network must use RFC1918 private IPv4 space")
    if not n.subnet_of(ipaddress.ip_network("10.0.0.0/8")) and not n.subnet_of(ipaddress.ip_network("172.16.0.0/12")) and not n.subnet_of(ipaddress.ip_network("192.168.0.0/16")):
        raise ValidationError("Lab network must be fully within RFC1918")
    return n


def ssid(value: str) -> str:
    if type(value) is not str:
        raise ValidationError("SSID must be text")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationError("SSID must be valid UTF-8") from exc
    if not 1 <= len(encoded) <= 32 or any(ord(c) < 32 or ord(c) == 127 for c in value) or "\n" in value:
        raise ValidationError("SSID must contain 1-32 UTF-8 bytes without controls")
    return value


def password(value: str) -> str:
    if type(value) is not str or not (8 <= len(value) <= 63) or any(not (32 <= ord(c) <= 126) for c in value):
        raise ValidationError("WPA2 passphrase requires 8-63 printable ASCII characters")
    return value


def uint(value: object, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValidationError(f"{name} must be an integer between {low} and {high}")
    return value


def country(value: str) -> str:
    if type(value) is not str or not COUNTRY_RE.fullmatch(value):
        raise ValidationError("country must be a two-letter ISO 3166 country code")
    return value


def ip_filter(value: str | None) -> str | None:
    if value is None:
        return None
    if type(value) is not str or len(value) > 64:
        raise ValidationError("Invalid IP filter")
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise ValidationError("Filter must be an IP address or CIDR") from exc


def validate_profile(network: str | None, name: str | None, secret: str | None) -> tuple[str, str, str | None]:
    # Default secret is generated at runtime, never hard-coded in the repository.
    provided = sum(x is not None for x in (network, name, secret))
    if provided not in (0, 3):
        raise ValidationError("Provide all of --network, --ssid, --password, or none of them")
    if provided == 0:
        return "192.168.50.0/24", "CHARMIFI-LAB", "CHARMIFI-TEST-ONLY!"
    return str(subnet(network)), ssid(name), password(secret)


@dataclass(frozen=True)
class NetworkPlan:
    network: str
    gateway: str
    dhcp_first: str
    dhcp_last: str


def network_plan(cidr: str) -> NetworkPlan:
    n = subnet(cidr)
    # For small subnets, use the available host range without overlapping gateway.
    gateway_int = int(n.network_address) + 1
    first_int = gateway_int + 1
    last_int = int(n.broadcast_address) - 1
    if n.num_addresses >= 256:
        first_int = int(n.network_address) + 100
        last_int = min(int(n.network_address) + 200, last_int)
    if first_int > last_int:
        raise ValidationError("Not enough addresses for DHCP")
    return NetworkPlan(str(n), str(ipaddress.ip_address(gateway_int)),
                       str(ipaddress.ip_address(first_int)), str(ipaddress.ip_address(last_int)))


def validate_run(raw: dict) -> dict:
    """Only this exact schema crosses the privileged boundary. Reject unknown keys."""
    if type(raw) is not dict:
        raise ValidationError("Expected JSON object")
    keys = {"flavor", "topology", "ap_iface", "wan_iface", "network", "ssid", "password", "country", "channel", "verbose", "silent", "capture", "output", "format", "emudhra", "watch", "recovery", "src", "dst", "port", "dry_run"}
    extra = set(raw) - keys
    if extra:
        raise ValidationError(f"Unexpected arguments: {sorted(extra)}")
    for flag in ("verbose", "silent", "capture", "emudhra", "watch", "dry_run"):
        if type(raw.get(flag, False)) is not bool:
            raise ValidationError(f"{flag} must be boolean")
    d = {"verbose": False, "silent": False, "capture": False, "emudhra": False, "watch": True, "dry_run": False, **raw}
    d["flavor"] = enum(d.get("flavor", "auto"), ALLOWED_FLAVORS, "flavor")
    d["topology"] = enum(d.get("topology", "auto"), ALLOWED_TOPOLOGIES, "topology")
    d["ap_iface"] = interface(d.get("ap_iface"))
    d["wan_iface"] = interface(d.get("wan_iface"))
    d["network"], d["ssid"], d["password"] = validate_profile(d.get("network"), d.get("ssid"), d.get("password"))
    d["country"] = country(d.get("country", "CL"))
    d["channel"] = uint(d.get("channel", 6), "channel", 1, 11)  # initial MVP only 2.4 GHz
    d["format"] = enum(d.get("format", "both"), ALLOWED_FORMATS, "format")
    d["recovery"] = enum(d.get("recovery", "safe"), ALLOWED_RECOVERY, "recovery")
    d["src"] = ip_filter(d.get("src"))
    d["dst"] = ip_filter(d.get("dst"))
    if d.get("port") is not None:
        d["port"] = uint(d["port"], "port", 1, 65535)
    if d.get("verbose") and d.get("silent"):
        raise ValidationError("--silent and --verbose are incompatible")
    if d.get("silent") and not d.get("output"):
        raise ValidationError("--silent requires --output")
    if d.get("output") is not None:
        if type(d["output"]) is not str or not 1 <= len(d["output"]) <= 512 or "\x00" in d["output"]:
            raise ValidationError("--output path invalid")
        if d["output"].startswith("-"):
            raise ValidationError("--output must be a directory path")
    if not d.get("output") and d.get("format") != "both":
        raise ValidationError("--format requires --output")
    if d["ap_iface"] is not None and d["wan_iface"] == d["ap_iface"]:
        raise ValidationError("WAN and AP interfaces must be distinct")
    # Restrict capture filter to AP subnet; do not permit unrelated host capture.
    ap_net = subnet(d["network"])
    if d["src"] and not ipaddress.ip_network(d["src"]).subnet_of(ap_net):
        raise ValidationError("--src must be inside AP client network")
    return d
