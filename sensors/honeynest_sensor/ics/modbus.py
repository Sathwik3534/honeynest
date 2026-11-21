"""Modbus/TCP honeypot: parses every request, answers like a small PLC, logs reads and writes.

Frame: MBAP header (transaction id u16, protocol id u16 = 0, length u16, unit id u8) + PDU.
All parsing is bounds-checked; malformed frames close the connection.
"""

from __future__ import annotations

import asyncio
import logging
import math
import random
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("honeynest.modbus")

MAX_ADU = 260
IDLE_TIMEOUT = 60.0
MAX_REQUESTS_PER_CONN = 1000
MAX_CONNECTIONS = 64

READ_FUNCS = {
    1: "read_coils",
    2: "read_discrete_inputs",
    3: "read_holding_registers",
    4: "read_input_registers",
}
WRITE_FUNCS = {
    5: "write_single_coil",
    6: "write_single_register",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
    22: "mask_write_register",
    23: "read_write_multiple_registers",
}
DIAG_FUNCS = {
    7: "read_exception_status",
    8: "diagnostics",
    11: "get_comm_event_counter",
    17: "report_server_id",
    43: "encapsulated_interface",
}

DEVICE_ID = {0: b"Generic PLC Systems", 1: b"GPS-M340", 2: b"v2.6.1"}


@dataclass
class ModbusObservation:
    event_type: str
    function: str
    unit: int
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


class RegisterBank:
    """65536 coils/registers with a few 'live' process values so reads look plausible."""

    def __init__(self) -> None:
        self.coils = bytearray(65536)
        self.holding = [0] * 65536
        rnd = random.Random(1337)  # noqa: S311 - simulation values
        for i in range(0, 40):
            self.holding[i] = rnd.randint(0, 1000)
        self.coils[0:8] = bytes([1, 0, 1, 1, 0, 0, 1, 0])

    def input_register(self, addr: int) -> int:
        # Slowly varying "sensor" values: tank level, temperature, pressure, flow ...
        t = time.time() / 30
        base = (addr % 8) * 120 + 200
        return int(base + 50 * math.sin(t + addr)) & 0xFFFF


def _exc(func: int, code: int) -> bytes:
    return bytes([func | 0x80, code])


def handle_pdu(bank: RegisterBank, unit: int, pdu: bytes) -> tuple[bytes, ModbusObservation]:
    """Process one PDU; returns (response PDU, observation). Pure apart from mutating ``bank``."""
    if not pdu:
        return _exc(0, 1), ModbusObservation("modbus.other", "empty", unit, "empty PDU")
    func = pdu[0]
    body = pdu[1:]

    if func in READ_FUNCS:
        if len(body) < 4:
            return _exc(func, 3), ModbusObservation(
                "modbus.other", READ_FUNCS[func], unit, "truncated read"
            )
        addr, qty = struct.unpack_from(">HH", body)
        limit = 2000 if func in (1, 2) else 125
        obs = ModbusObservation(
            "modbus.read",
            READ_FUNCS[func],
            unit,
            f"{READ_FUNCS[func]} addr={addr} qty={qty}",
            {"address": addr, "quantity": qty},
        )
        if not 1 <= qty <= limit or addr + qty > 65536:
            return _exc(func, 3), obs
        if func in (1, 2):
            bits = bank.coils[addr : addr + qty]
            out = bytearray((qty + 7) // 8)
            for i, b in enumerate(bits):
                if b:
                    out[i // 8] |= 1 << (i % 8)
            return bytes([func, len(out)]) + bytes(out), obs
        regs = (
            bank.holding[addr : addr + qty]
            if func == 3
            else [bank.input_register(addr + i) for i in range(qty)]
        )
        return bytes([func, 2 * qty]) + struct.pack(f">{qty}H", *regs), obs

    if func in WRITE_FUNCS:
        name = WRITE_FUNCS[func]
        try:
            if func == 5:
                addr, val = struct.unpack_from(">HH", body)
                bank.coils[addr] = 1 if val == 0xFF00 else 0
                return pdu[:5], ModbusObservation(
                    "modbus.write",
                    name,
                    unit,
                    f"coil {addr} := {int(val == 0xFF00)}",
                    {"address": addr, "values": [int(val == 0xFF00)]},
                )
            if func == 6:
                addr, val = struct.unpack_from(">HH", body)
                bank.holding[addr] = val
                return pdu[:5], ModbusObservation(
                    "modbus.write",
                    name,
                    unit,
                    f"register {addr} := {val}",
                    {"address": addr, "values": [val]},
                )
            if func == 15:
                addr, qty, nbytes = struct.unpack_from(">HHB", body)
                raw = body[5 : 5 + nbytes]
                if not 1 <= qty <= 1968 or len(raw) < (qty + 7) // 8 or addr + qty > 65536:
                    raise ValueError
                vals = [(raw[i // 8] >> (i % 8)) & 1 for i in range(qty)]
                bank.coils[addr : addr + qty] = bytes(vals)
                return bytes([func]) + struct.pack(">HH", addr, qty), ModbusObservation(
                    "modbus.write",
                    name,
                    unit,
                    f"coils {addr}..{addr + qty - 1}",
                    {"address": addr, "quantity": qty, "values": vals[:64]},
                )
            if func == 16:
                addr, qty, nbytes = struct.unpack_from(">HHB", body)
                if (
                    not 1 <= qty <= 123
                    or nbytes != 2 * qty
                    or len(body) < 5 + nbytes
                    or addr + qty > 65536
                ):
                    raise ValueError
                vals = list(struct.unpack_from(f">{qty}H", body, 5))
                bank.holding[addr : addr + qty] = vals
                return bytes([func]) + struct.pack(">HH", addr, qty), ModbusObservation(
                    "modbus.write",
                    name,
                    unit,
                    f"registers {addr}..{addr + qty - 1}",
                    {"address": addr, "quantity": qty, "values": vals[:64]},
                )
            if func == 22:
                addr, and_m, or_m = struct.unpack_from(">HHH", body)
                bank.holding[addr] = (bank.holding[addr] & and_m) | (or_m & ~and_m & 0xFFFF)
                return pdu[:7], ModbusObservation(
                    "modbus.write",
                    name,
                    unit,
                    f"mask write register {addr}",
                    {"address": addr, "and": and_m, "or": or_m},
                )
            if func == 23:
                raddr, rqty, waddr, wqty, nbytes = struct.unpack_from(">HHHHB", body)
                if not (
                    1 <= rqty <= 125
                    and 1 <= wqty <= 121
                    and nbytes == 2 * wqty
                    and len(body) >= 9 + nbytes
                ):
                    raise ValueError
                vals = list(struct.unpack_from(f">{wqty}H", body, 9))
                bank.holding[waddr : waddr + wqty] = vals
                regs = bank.holding[raddr : raddr + rqty]
                return bytes([func, 2 * rqty]) + struct.pack(f">{rqty}H", *regs), ModbusObservation(
                    "modbus.write",
                    name,
                    unit,
                    f"read/write at {waddr}",
                    {"address": waddr, "values": vals[:64]},
                )
        except (struct.error, ValueError, IndexError):
            return _exc(func, 3), ModbusObservation(
                "modbus.write", name, unit, f"malformed {name}", {"raw": body[:32].hex()}
            )

    if func == 43 and body[:1] == b"\x0e":
        objs = b"".join(bytes([k, len(v)]) + v for k, v in DEVICE_ID.items())
        resp = bytes([43, 0x0E, 0x01, 0x01, 0x00, 0x00, len(DEVICE_ID)]) + objs
        return resp, ModbusObservation(
            "modbus.diagnostic", "read_device_identification", unit, "read device identification"
        )
    if func in DIAG_FUNCS:
        if func == 8 and len(body) >= 4:
            return pdu[:5], ModbusObservation(
                "modbus.diagnostic",
                "diagnostics",
                unit,
                f"diagnostics sub={_u16(body)}",
                {"subfunction": _u16(body)},
            )
        if func == 17:
            sid = DEVICE_ID[1]
            return bytes([17, len(sid) + 1]) + sid + b"\xff", ModbusObservation(
                "modbus.diagnostic", "report_server_id", unit, "report server id"
            )
        return _exc(func, 1), ModbusObservation(
            "modbus.diagnostic", DIAG_FUNCS[func], unit, DIAG_FUNCS[func]
        )
    return _exc(func, 1), ModbusObservation(
        "modbus.other", f"0x{func:02x}", unit, f"unsupported function {func}", {"function": func}
    )


def _u16(b: bytes) -> int:
    return int(struct.unpack_from(">H", b)[0])


Emit = Callable[[str, int | None, ModbusObservation, str], None]


class ModbusServer:
    def __init__(self, emit: Emit) -> None:
        self.bank = RegisterBank()
        self.emit = emit
        self.active = 0
        self._server: asyncio.Server | None = None

    async def start(self, port: int) -> None:
        self._server = await asyncio.start_server(self._client, "0.0.0.0", port, limit=MAX_ADU)

    def close(self) -> None:
        if self._server:
            self._server.close()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", None)
        ip, port = str(peer[0]), peer[1]
        if self.active >= MAX_CONNECTIONS:
            writer.close()
            return
        self.active += 1
        session = f"mb{int(time.time() * 1000):x}{(port or 0):x}"
        try:
            for _ in range(MAX_REQUESTS_PER_CONN):
                header = await asyncio.wait_for(reader.readexactly(7), IDLE_TIMEOUT)
                tid, proto, length, unit = struct.unpack(">HHHB", header)
                if proto != 0 or not 2 <= length <= MAX_ADU - 6:
                    self.emit(
                        ip,
                        port,
                        ModbusObservation(
                            "modbus.other",
                            "bad_mbap",
                            unit,
                            "invalid MBAP header",
                            {"raw": header.hex()},
                        ),
                        session,
                    )
                    break
                pdu = await asyncio.wait_for(reader.readexactly(length - 1), IDLE_TIMEOUT)
                resp, obs = handle_pdu(self.bank, unit, pdu)
                self.emit(ip, port, obs, session)
                writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
                await writer.drain()
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.active -= 1
            writer.close()
