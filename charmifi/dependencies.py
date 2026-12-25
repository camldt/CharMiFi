"""Conservative dependency inventory; no arbitrary package or URL installation."""
from __future__ import annotations
import subprocess
from pathlib import Path
from .discovery import locate, shell_read
from .system import valid_root_binary
from .validation import ValidationError

PACKAGE_MAP={
    "hostapd":"hostapd", "dnsmasq":"dnsmasq-base", "iptables":"iptables", "nft":"nftables",
    "ip":"iproute2", "iw":"iw", "rfkill":"rfkill", "ethtool":"ethtool", "lsusb":"usbutils", "tcpdump":"tcpdump", "mitmdump":"mitmproxy",
}
CORE = ("hostapd", "dnsmasq", "ip", "iw", "rfkill", "iptables", "tcpdump")


def audit() -> dict:
    result={}
    for name,pkg in PACKAGE_MAP.items():
        path=locate(name)
        if not path:
            result[name]={"status":"missing", "package":pkg}
            continue
        try:
            checked=valid_root_binary(path)
            # Advisory check: dpkg -V reports modifications, not an independent cryptographic attestation.
            owner=shell_read(["/usr/bin/dpkg-query", "-S", checked]).split(": ",1)[0].strip()
            # Verify the package that owns the actual executable (dnsmasq-base, etc.).
            owner=owner.split(":",1)[0]
            verified=shell_read(["/usr/bin/dpkg", "--verify", owner]) if Path("/usr/bin/dpkg").exists() else "unavailable"
            result[name]={"status":"verified" if not verified.strip() else "needs-review", "package":pkg, "owning_package":owner, "path":checked,
                          "dpkg_verify":verified[:300]}
        except (ValidationError, OSError) as exc:
            result[name]={"status":"untrusted", "package":pkg, "reason":str(exc)}
    return result


def missing_packages(with_mitm: bool) -> list[str]:
    names=[*CORE]
    if with_mitm:
        names.append("mitmdump")
    state=audit()
    return sorted(set(PACKAGE_MAP[name] for name in names if state[name]["status"] == "missing"))


def safe_apt_sources() -> None:
    """Fail-closed official-mirror URL allowlist (alpha). apt-secure authenticates packages."""
    import re
    from urllib.parse import urlparse
    approved={"http.kali.org","kali.download","deb.debian.org","security.debian.org",
              "archive.debian.org","archive.raspberrypi.com","raspbian.raspberrypi.com",
              "raspbian.raspberrypi.org"}
    files=[Path("/etc/apt/sources.list")]
    sources_dir=Path("/etc/apt/sources.list.d")
    if sources_dir.exists():
        files.extend([x for x in sources_dir.iterdir() if x.suffix in (".list", ".sources")])
    for p in files:
        if not p.exists():
            continue
        stat=p.stat()
        if stat.st_uid!=0 or stat.st_mode&0o022:
            raise ValidationError(f"Untrusted APT source file permissions: {p}")
        data=p.read_text(errors="replace")
        if re.search(r"trusted\s*=\s*yes|allow-insecure|allow-unauthenticated|check-valid-until\s*=\s*no",data,re.I):
            raise ValidationError(f"Insecure APT source setting in {p}")
        for line in data.splitlines():
            line=line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("deb ","deb-src ","URIs:")):
                urls=re.findall(r"https?://[^\s]+",line)
                if not urls or any(urlparse(url).hostname not in approved for url in urls):
                    raise ValidationError(f"APT source requires manual approval: {p}")
    # Block explicitly insecure APT overrides in common configuration files.
    for conf in [Path('/etc/apt/apt.conf'), *Path('/etc/apt/apt.conf.d').glob('*')]:
        if conf.is_file():
            data=conf.read_text(errors='replace')
            if re.search(r'AllowUnauthenticated.*true|AllowInsecureRepositories.*true',data,re.I):
                raise ValidationError(f'Insecure APT override: {conf}')


def install_missing(with_mitm: bool) -> list[str]:
    packages=missing_packages(with_mitm)
    if not packages:
        return []
    safe_apt_sources()
    apt=valid_root_binary("/usr/bin/apt-get")
    env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C", "DEBIAN_FRONTEND":"noninteractive"}
    # Do not bypass apt signature checks. User must ensure distro repository trust.
    subprocess.run([apt,"update"],check=True,env=env,stdin=subprocess.DEVNULL,timeout=180)
    subprocess.run([apt,"install","--no-install-recommends","-y",*packages],check=True,env=env,stdin=subprocess.DEVNULL,timeout=300)
    after=audit()
    if any(after[n]["status"] != "verified" for n in CORE):
        raise RuntimeError("Post-install dependency verification failed")
    return packages
