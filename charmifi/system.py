"""Restricted execution and filesystem helpers."""
from __future__ import annotations
import os
import re
import unicodedata
import shutil
import stat
import subprocess
from pathlib import Path
from .validation import ValidationError

TRUSTED_BINARY_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin")
DEFAULT_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": "/var/lib/charmifi"}
ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))")


def sanitize_display(value: str, limit: int = 400) -> str:
    """Ensure untrusted network text cannot control an ANSI terminal."""
    value = ANSI_RE.sub("", str(value))
    return "".join(c if (c == "\t" or (unicodedata.category(c)[0] != "C" and c not in "\u202a\u202b\u202c\u202d\u202e")) else "?" for c in value[:limit])


def valid_root_binary(path: str, *, packages: bool = True) -> str:
    """Conservative origin checks. Assumes host root-of-trust is uncompromised."""
    p = Path(path)
    if not p.is_absolute() or not p.exists():
        raise ValidationError("Missing trusted executable")
    real = p.resolve(strict=True)
    if str(real.parent) not in TRUSTED_BINARY_DIRS and not str(real).startswith("/opt/charmifi/venv/bin/"):
        raise ValidationError(f"Untrusted executable location: {sanitize_display(str(real))}")
    for node in [real, *real.parents]:
        st = node.stat()
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValidationError(f"Executable path not root-owned/non-writable: {sanitize_display(str(node))}")
        if node == Path("/"):
            break
    if not real.is_file() or not os.access(real, os.X_OK):
        raise ValidationError("Not an executable regular file")
    if packages and not str(real).startswith("/opt/charmifi/venv/"):
        r = subprocess.run(["/usr/bin/dpkg-query", "-S", str(real)], env=DEFAULT_ENV,
                           capture_output=True, text=True, timeout=10, check=False)
        if r.returncode != 0:
            raise ValidationError(f"Executable not owned by a Debian package: {sanitize_display(str(real))}")
    return str(real)


def find_binary(name: str, *, mandatory: bool = True) -> str | None:
    if name not in {"hostapd", "dnsmasq", "iptables", "nft", "ip", "iw", "rfkill", "ethtool", "lsusb", "tcpdump", "mitmdump", "journalctl", "systemctl", "nmcli", "apt-get", "dpkg-query"}:
        raise ValidationError("Unknown executable requested")
    for base in TRUSTED_BINARY_DIRS:
        candidate = str(Path(base) / name)
        if Path(candidate).exists():
            return valid_root_binary(candidate)
    if mandatory:
        raise ValidationError(f"Dependency missing or not approved: {name}")
    return None


def cmd(name: str, args: list[str], *, timeout: float = 12, check: bool = False) -> subprocess.CompletedProcess[str]:
    path = find_binary(name)
    return subprocess.run([path, *args], capture_output=True, text=True, timeout=timeout,
                          check=check, env=DEFAULT_ENV, stdin=subprocess.DEVNULL)


def require_installed_helper() -> Path:
    """Prevent sudo-executing Python imported from a user-writable source checkout."""
    base = Path(__file__).resolve().parent.parent
    if base != Path("/opt/charmifi/app"):
        raise ValidationError("Privileged execution requires a root-owned /opt/charmifi installation")
    for path in (Path("/opt"), Path("/opt/charmifi"), Path("/opt/charmifi/bin"), base, base / "charmifi", Path(__file__).resolve(), Path("/opt/charmifi/bin/charmifi-helper")):
        st = path.stat()
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValidationError(f"Insecure installed code ownership/permissions: {path}")
    return base


def safe_output_directory(raw_path: str, caller_uid: int) -> tuple[Path, int]:
    """Open an existing caller-owned output directory, rejecting symlink leaf and open permissions."""
    p = Path(raw_path)
    if not p.is_absolute() or len(str(p)) > 512 or "\x00" in str(p):
        raise ValidationError("Output directory must be an absolute path")
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != caller_uid or st.st_mode & stat.S_IWOTH:
            raise ValidationError("Output directory must be caller-owned and not world writable")
        return p, fd
    except Exception:
        os.close(fd)
        raise


def create_output_file(directory_fd: int, basename: str, uid: int) -> int:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", basename):
        raise ValidationError("Invalid output basename")
    fd = os.open(basename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory_fd)
    os.fchown(fd, uid, -1)
    return fd
