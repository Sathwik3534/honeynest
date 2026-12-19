"""Wire format for sensor -> API event batches.

Structural fields (event type, IPs, ports, ids) are validated strictly and a bad value rejects the
batch. Attacker-controlled free text (usernames, commands, paths, ...) is *normalised* instead:
NUL bytes are escaped (Postgres rejects them), and values are truncated rather than rejected so a
hostile 1 MB username can't make the sensor drop the whole batch.
"""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
)
from pydantic_core import to_json

EVENT_TYPES = frozenset(
    {
        "conn.open",
        "conn.close",
        "ssh.client_version",
        "ssh.login_failed",
        "ssh.login_success",
        "ssh.session_start",
        "ssh.command",
        "ssh.session_end",
        "http.request",
        "http.login_attempt",
        "ics.connect",
        "s7.setup",
        "s7.read",
        "s7.write",
        "s7.szl_read",
        "s7.cpu_stop",
        "s7.cpu_start",
        "s7.upload",
        "s7.download",
        "s7.other",
        "modbus.read",
        "modbus.write",
        "modbus.diagnostic",
        "modbus.other",
    }
)

MAX_DATA_BYTES = 8 * 1024
MAX_DATA_DEPTH = 5


def clean_text(value: str) -> str:
    """Make attacker text storable: escape NULs, drop invalid surrogates."""
    if "\x00" in value:
        value = value.replace("\x00", "\\x00")
    return value.encode("utf-8", "replace").decode("utf-8")


def _truncating(max_len: int) -> Any:
    def f(v: Any) -> Any:
        if v is None:
            return None
        if not isinstance(v, str):
            v = str(v)
        return clean_text(v)[:max_len]

    return BeforeValidator(f)


def _clean_json(value: Any, depth: int = 0) -> Any:
    if depth > MAX_DATA_DEPTH:
        return "[depth limit]"
    if isinstance(value, str):
        return clean_text(value)[:2048]
    if isinstance(value, dict):
        return {
            clean_text(str(k))[:64]: _clean_json(v, depth + 1) for k, v in list(value.items())[:50]
        }
    if isinstance(value, list):
        return [_clean_json(v, depth + 1) for v in value[:100]]
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)  # JSONB rejects NaN/Infinity
    if isinstance(value, bool | int | float) or value is None:
        return value
    return clean_text(str(value))[:2048]


def _validate_data(value: dict[str, Any]) -> dict[str, Any]:
    cleaned = _clean_json(value)
    if len(to_json(cleaned)) > MAX_DATA_BYTES:
        return {"_truncated": True}
    return cleaned  # type: ignore[no-any-return]


def _validate_ip(value: str) -> str:
    return str(ipaddress.ip_address(value))


def _validate_event_type(value: str) -> str:
    if value not in EVENT_TYPES:
        raise ValueError("unknown event_type")
    return value


AttackerText128 = Annotated[str | None, _truncating(128)]
AttackerText512 = Annotated[str | None, _truncating(512)]
AttackerText1024 = Annotated[str | None, _truncating(1024)]
AttackerText4096 = Annotated[str | None, _truncating(4096)]
Port = Annotated[int, Field(ge=0, le=65535)]
SessionId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{1,64}$")]


class IngestEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ts: datetime | None = None
    event_type: Annotated[str, AfterValidator(_validate_event_type)]
    src_ip: Annotated[str, StringConstraints(max_length=45), AfterValidator(_validate_ip)]
    src_port: Port | None = None
    dst_port: Port | None = None
    session_id: SessionId | None = None
    username: AttackerText128 = None
    password: AttackerText128 = None
    command: AttackerText4096 = None
    http_method: Annotated[str | None, _truncating(16)] = None
    http_path: AttackerText1024 = None
    user_agent: AttackerText512 = None
    data: Annotated[dict[str, Any], AfterValidator(_validate_data)] = Field(default_factory=dict)


class IngestBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sensor_version: Annotated[str | None, StringConstraints(max_length=32)] = None
    events: list[IngestEvent] = Field(default_factory=list, max_length=500)


class IngestResult(BaseModel):
    accepted: int
