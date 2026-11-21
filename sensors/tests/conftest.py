from __future__ import annotations

import socket
from typing import Any

import pytest

from honeynest_sensor.config import SensorConfig

KEY_ID = "a" * 24
SECRET = ("b" * 64).encode()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class CollectingReporter:
    """Stand-in for Reporter that just records emitted events."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def emit(self, event: dict[str, Any]) -> None:
        self.events.append(event)

    def of_type(self, t: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["event_type"] == t]


@pytest.fixture
def config() -> SensorConfig:
    return SensorConfig(
        api_url="http://127.0.0.1:9",
        key_id=KEY_ID,
        secret=SECRET,
        hostname="test-host",
        ssh_port=free_port(),
        http_port=free_port(),
        s7_port=free_port(),
        modbus_port=free_port(),
        public_ports={"ssh": 22, "http": 80, "s7": 102, "modbus": 502},
        flush_seconds=0.05,
        heartbeat_seconds=3600,
    )


@pytest.fixture
def reporter() -> CollectingReporter:
    return CollectingReporter()
