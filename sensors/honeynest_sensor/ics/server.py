"""ICS honeypot (S7comm + Modbus/TCP). Implemented in phase 6."""

from __future__ import annotations

from honeynest_sensor.config import SensorConfig
from honeynest_sensor.reporter import Reporter


async def run(config: SensorConfig, reporter: Reporter) -> list[object]:
    raise NotImplementedError("ICS sensor not implemented yet")
