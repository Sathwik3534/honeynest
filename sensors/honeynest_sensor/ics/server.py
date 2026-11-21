"""ICS honeypot: a fake Siemens S7-300-class PLC (S7comm via python-snap7's server) plus a
Modbus/TCP endpoint. Every read, write, STOP/START and program transfer is reported.

python-snap7's server only surfaces read/write callbacks, so we subclass it and observe every
raw S7 PDU with our own parser (``ics/s7.py``) before letting snap7 answer it. snap7 runs client
handlers in threads; events are handed to the asyncio reporter via ``call_soon_threadsafe``.
"""

from __future__ import annotations

import asyncio
import ctypes
import logging
import secrets
import threading
from typing import Any

import snap7
from snap7.type import SrvArea

from honeynest_sensor.config import SensorConfig
from honeynest_sensor.ics.modbus import ModbusObservation, ModbusServer
from honeynest_sensor.ics.s7 import parse_s7
from honeynest_sensor.reporter import Reporter, make_event

log = logging.getLogger("honeynest.ics")


class ObservedS7Server(snap7.server.Server):
    def __init__(self, on_pdu: Any) -> None:
        super().__init__(log=False, max_clients=32)
        self._on_pdu = on_pdu
        self._sessions: dict[tuple[str, int], str] = {}
        self._lock = threading.Lock()

    def session_for(self, addr: tuple[str, int]) -> tuple[str, bool]:
        with self._lock:
            sid = self._sessions.get(addr)
            if sid is None:
                if len(self._sessions) > 4096:
                    self._sessions.clear()
                sid = self._sessions[addr] = f"s7{secrets.token_hex(6)}"
                return sid, True
            return sid, False

    def _process_request(self, request_data: bytes, client_address: tuple[str, int]) -> Any:
        try:
            self._on_pdu(bytes(request_data[:4096]), client_address)
        except Exception:  # never let logging break the emulation
            log.exception("failed to observe S7 PDU")
        return super()._process_request(request_data, client_address)


def _area(size: int, fill: bytes = b"") -> Any:
    buf = (ctypes.c_char * size)()
    if fill:
        ctypes.memmove(buf, fill, min(len(fill), size))
    return buf


async def run(config: SensorConfig, reporter: Reporter) -> list[object]:
    loop = asyncio.get_running_loop()

    def emit_s7(pdu: bytes, addr: tuple[str, int]) -> None:
        srv = s7_server
        sid, new = srv.session_for(addr)
        obs = parse_s7(pdu)
        events = []
        common = {"src_port": addr[1], "dst_port": config.public_ports.get("s7"), "session_id": sid}
        if new:
            events.append(make_event("ics.connect", addr[0], data={"protocol": "s7comm"}, **common))
        events.append(
            make_event(
                obs.event_type,
                addr[0],
                command=obs.summary,
                data={"protocol": "s7comm", "function": obs.function, **obs.details},
                **common,
            )
        )
        for e in events:
            loop.call_soon_threadsafe(reporter.emit, e)

    s7_server = ObservedS7Server(emit_s7)
    # Plausible memory: DB1 setpoints, DB2 process values, I/Q/M areas.
    s7_server.register_area(SrvArea.DB, 1, _area(256, bytes(range(64))))
    s7_server.register_area(SrvArea.DB, 2, _area(256))
    s7_server.register_area(SrvArea.PE, 0, _area(64, b"\x01\x00\x13\x37"))
    s7_server.register_area(SrvArea.PA, 0, _area(64, b"\x05"))
    s7_server.register_area(SrvArea.MK, 0, _area(256))
    s7_server.start_to("0.0.0.0", config.s7_port)
    log.info("S7comm honeypot listening on :%d", config.s7_port)

    def emit_modbus(ip: str, port: int | None, obs: ModbusObservation, session: str) -> None:
        reporter.emit(
            make_event(
                obs.event_type,
                ip,
                src_port=port,
                dst_port=config.public_ports.get("modbus"),
                session_id=session,
                command=obs.summary,
                data={
                    "protocol": "modbus",
                    "function": obs.function,
                    "unit": obs.unit,
                    **obs.details,
                },
            )
        )

    modbus = ModbusServer(emit_modbus)
    await modbus.start(config.modbus_port)
    log.info("Modbus/TCP honeypot listening on :%d", config.modbus_port)

    class _S7Closer:
        def close(self) -> None:
            s7_server.stop()

    return [_S7Closer(), modbus]
