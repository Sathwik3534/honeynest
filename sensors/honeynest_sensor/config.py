"""Sensor configuration (environment only; the image has a read-only filesystem)."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

KEY_RE = re.compile(r"^hnk_([a-f0-9]{24})_([a-f0-9]{64})$")


class ConfigError(ValueError):
    pass


def parse_sensor_key(key: str) -> tuple[str, bytes]:
    """``hnk_<key_id>_<secret>`` -> (key_id, secret bytes)."""
    m = KEY_RE.match(key.strip())
    if not m:
        raise ConfigError("HN_SENSOR_KEY is malformed (expected hnk_<24 hex>_<64 hex>)")
    return m.group(1), m.group(2).encode()


def check_api_url(url: str) -> None:
    """Sensor -> API traffic carries attack data and signed requests: require TLS unless the API
    is clearly local (loopback, private address, or a single-label Docker service name like
    ``api``). Override with HN_ALLOW_INSECURE_API=true for lab setups."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("HN_API_URL must be an http(s) URL")
    if parsed.scheme == "https" or _bool("HN_ALLOW_INSECURE_API"):
        return
    host = parsed.hostname
    if "." not in host or host.endswith(".internal") or host == "localhost":
        return
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback:
            return
    except ValueError:
        pass
    raise ConfigError(f"refusing plain-HTTP API URL for public host {host!r}; use https://")


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw else default


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class SensorConfig:
    api_url: str
    key_id: str
    secret: bytes
    hostname: str = "srv-prod-01"
    ssh_port: int = 2222
    http_port: int = 8080
    s7_port: int = 10102
    modbus_port: int = 5020
    # Ports the attacker *sees* (the host side of -p mappings), recorded as dst_port.
    public_ports: dict[str, int] = field(default_factory=dict)
    trust_xff: bool = False
    batch_size: int = 200
    flush_seconds: float = 2.0
    heartbeat_seconds: float = 30.0
    max_queue: int = 20_000

    @classmethod
    def from_env(cls) -> SensorConfig:
        api_url = os.environ.get("HN_API_URL", "").rstrip("/")
        check_api_url(api_url)
        key_id, secret = parse_sensor_key(os.environ.get("HN_SENSOR_KEY", ""))
        return cls(
            api_url=api_url,
            key_id=key_id,
            secret=secret,
            hostname=os.environ.get("HN_HOSTNAME", "srv-prod-01")[:63],
            ssh_port=_int("HN_SSH_PORT", 2222),
            http_port=_int("HN_HTTP_PORT", 8080),
            s7_port=_int("HN_S7_PORT", 10102),
            modbus_port=_int("HN_MODBUS_PORT", 5020),
            public_ports={
                "ssh": _int("HN_PUBLIC_SSH_PORT", 22),
                "http": _int("HN_PUBLIC_HTTP_PORT", 80),
                "s7": _int("HN_PUBLIC_S7_PORT", 102),
                "modbus": _int("HN_PUBLIC_MODBUS_PORT", 502),
            },
            trust_xff=_bool("HN_TRUST_XFF"),
        )
