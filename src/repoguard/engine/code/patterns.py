"""Small value checks shared by the code readers."""

from __future__ import annotations

import ipaddress
import re

SENSITIVE = (
    ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".git-credentials", ".netrc",
    ".kube/config", ".docker/config.json", "login data", "logins.json", "key4.db",
    "/etc/shadow", "/etc/sudoers", "launchagents", "launchdaemons", ".bashrc", ".zshrc",
    "/etc/cron", "crontab", "currentversion\\run", "wallet.dat", "local extension settings",
)
_IP = re.compile(r"(?:https?|wss?|tcp|ftp)://(\d{1,3}(?:\.\d{1,3}){3})")
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{400,}")


def sensitive_location(value: str) -> str | None:
    lowered = value.lower()
    return next((item for item in SENSITIVE if item in lowered), None)


def raw_public_ip(value: str) -> str | None:
    for match in _IP.finditer(value):
        try:
            ip = ipaddress.ip_address(match.group(1))
        except ValueError:
            continue
        if ip.is_global:
            return str(ip)
    return None


def is_encoded_blob(value: str) -> bool:
    if value.startswith("data:image") or len(value) < 400:
        return False
    match = _BLOB.search(value)
    if not match:
        return False
    blob = match.group(0)
    return len(set(blob)) > 16
