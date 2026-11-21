import asyncio
import importlib.util
import random
import struct
from pathlib import Path

import pytest

from honeynest_sensor.ics import server as ics_server
from honeynest_sensor.ics.modbus import RegisterBank, handle_pdu
from honeynest_sensor.ics.s7 import parse_s7

SIM_PATH = Path(__file__).resolve().parents[2] / "scripts" / "simulate_attacks.py"


def _sim():
    spec = importlib.util.spec_from_file_location("simulate_attacks", SIM_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _s7(pdu_with_cotp: bytes) -> bytes:
    assert pdu_with_cotp[:3] == b"\x02\xf0\x80"
    return pdu_with_cotp[3:]


# --------------------------------------------------------------------------------- S7 parser


def test_parse_simulator_pdus():
    sim = _sim()
    setup = parse_s7(_s7(sim.S7_SETUP))
    assert setup.event_type == "s7.setup" and setup.details["pdu_length"] == 480

    read = parse_s7(_s7(sim.S7_READ_DB1))
    assert read.event_type == "s7.read"
    assert read.details["items"][0] == {
        "area": "DB",
        "db": 1,
        "start": 0,
        "bit": 0,
        "length": 4,
        "transport": 2,
    }
    assert read.summary == "read DB1.DBB0 len=4"

    write = parse_s7(_s7(sim.S7_WRITE_DB1))
    assert write.event_type == "s7.write"
    assert write.details["values"] == ["deadbeef"]

    stop = parse_s7(_s7(sim.S7_CPU_STOP))
    assert stop.event_type == "s7.cpu_stop"
    assert stop.details["service"] == "P_PROGRAM"


def test_parse_plc_control_and_transfers():
    # PLC control (hot restart): func 0x28, 7 bytes, param block len 0, name "P_PROGRAM"
    params = bytes([0x28, 0, 0, 0, 0, 0, 0, 0xFD, 0x00, 0x00, 9]) + b"P_PROGRAM"
    pdu = bytes([0x32, 1, 0, 0, 0, 5]) + struct.pack(">HH", len(params), 0) + params
    obs = parse_s7(pdu)
    assert obs.event_type == "s7.cpu_start" and obs.details["service"] == "P_PROGRAM"
    for func, et in ((0x1A, "s7.download"), (0x1D, "s7.upload")):
        p = bytes([func]) + bytes(8)
        assert (
            parse_s7(bytes([0x32, 1, 0, 0, 0, 6]) + struct.pack(">HH", len(p), 0) + p).event_type
            == et
        )


def test_parse_szl_userdata():
    params = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00])
    data = bytes([0xFF, 0x09, 0x00, 0x04, 0x00, 0x11, 0x00, 0x00])
    pdu = bytes([0x32, 7, 0, 0, 0, 7]) + struct.pack(">HH", len(params), len(data)) + params + data
    obs = parse_s7(pdu)
    assert obs.event_type == "s7.szl_read" and obs.details["szl_id"] == 0x0011


def test_parser_never_raises_on_garbage():
    rnd = random.Random(42)
    for n in range(2000):
        size = rnd.randint(0, 80)
        blob = bytes(rnd.getrandbits(8) for _ in range(size))
        if n % 2:
            blob = b"\x32" + blob  # force the S7 path
        obs = parse_s7(blob)
        assert obs.event_type.startswith("s7.")


# ------------------------------------------------------------------------------------ Modbus


def test_modbus_reads():
    bank = RegisterBank()
    resp, obs = handle_pdu(bank, 1, bytes([3]) + struct.pack(">HH", 0, 4))
    assert obs.event_type == "modbus.read" and obs.details == {"address": 0, "quantity": 4}
    assert resp[0] == 3 and resp[1] == 8 and len(resp) == 10
    resp, obs = handle_pdu(bank, 1, bytes([1]) + struct.pack(">HH", 0, 8))
    assert resp == bytes([1, 1, 0b01001101])
    resp, _ = handle_pdu(bank, 1, bytes([3]) + struct.pack(">HH", 0, 500))
    assert resp == bytes([0x83, 3])  # illegal data value


def test_modbus_writes_mutate_bank_and_are_logged():
    bank = RegisterBank()
    resp, obs = handle_pdu(bank, 1, bytes([6]) + struct.pack(">HH", 10, 4242))
    assert obs.event_type == "modbus.write" and obs.details["values"] == [4242]
    assert bank.holding[10] == 4242 and resp == bytes([6]) + struct.pack(">HH", 10, 4242)
    _, obs = handle_pdu(
        bank, 1, bytes([16]) + struct.pack(">HHB", 20, 2, 4) + struct.pack(">HH", 7, 8)
    )
    assert bank.holding[20:22] == [7, 8] and obs.details["quantity"] == 2
    _, obs = handle_pdu(bank, 1, bytes([15]) + struct.pack(">HHB", 100, 8, 1) + b"\xff")
    assert list(bank.coils[100:108]) == [1] * 8
    _, obs = handle_pdu(bank, 1, bytes([5]) + struct.pack(">HH", 3, 0xFF00))
    assert bank.coils[3] == 1


def test_modbus_malformed_and_unknown():
    bank = RegisterBank()
    resp, obs = handle_pdu(bank, 1, bytes([16]) + struct.pack(">HHB", 0, 200, 1))
    assert resp == bytes([0x90, 3]) and obs.event_type == "modbus.write"
    resp, obs = handle_pdu(bank, 1, bytes([0x5A]))
    assert resp == bytes([0xDA, 1]) and obs.event_type == "modbus.other"
    resp, obs = handle_pdu(bank, 1, bytes([0x2B, 0x0E, 0x01, 0x00]))
    assert obs.event_type == "modbus.diagnostic" and b"Generic PLC Systems" in resp
    rnd = random.Random(7)
    for _ in range(2000):
        handle_pdu(bank, 1, bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 40))))


# ----------------------------------------------------------------------------- integration


async def _wait(pred, timeout=5.0):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        if pred():
            return True
        await asyncio.sleep(0.05)
    return False


async def test_ics_end_to_end_with_real_clients(config, reporter):
    import snap7

    closers = await ics_server.run(config, reporter)
    try:

        def s7_session():
            c = snap7.client.Client()
            c.connect("127.0.0.1", 0, 2, config.s7_port)
            data = c.db_read(1, 0, 4)
            c.db_write(1, 0, bytearray(b"\xde\xad\xbe\xef"))
            c.plc_stop()
            c.disconnect()
            return bytes(data)

        data = await asyncio.to_thread(s7_session)
        assert data == bytes(range(4))

        reader, writer = await asyncio.open_connection("127.0.0.1", config.modbus_port)
        writer.write(struct.pack(">HHHB", 1, 0, 6, 1) + bytes([6]) + struct.pack(">HH", 1, 9999))
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(64), 3)
        assert resp[7] == 6
        writer.close()

        assert await _wait(
            lambda: reporter.of_type("s7.cpu_stop") and reporter.of_type("modbus.write")
        )
    finally:
        for c in closers:
            c.close()

    assert reporter.of_type("ics.connect")
    reads = reporter.of_type("s7.read")
    assert any("DB1.DBB0" in e["command"] for e in reads)
    w = reporter.of_type("s7.write")[0]
    assert w["data"]["values"] == ["deadbeef"] and w["dst_port"] == 102
    assert reporter.of_type("s7.cpu_stop")[0]["src_ip"] == "127.0.0.1"
    mb = reporter.of_type("modbus.write")[0]
    assert mb["data"]["values"] == [9999] and mb["dst_port"] == 502


@pytest.mark.parametrize("bad", [b"", b"\x03\x00\x00\x05\x00", b"GET / HTTP/1.0\r\n\r\n"])
async def test_s7_port_survives_garbage(config, reporter, bad):
    closers = await ics_server.run(config, reporter)
    try:
        _, w = await asyncio.open_connection("127.0.0.1", config.s7_port)
        w.write(bad)
        await w.drain()
        w.close()
        await asyncio.sleep(0.2)
        # Still serving afterwards.
        _, w2 = await asyncio.open_connection("127.0.0.1", config.s7_port)
        w2.close()
    finally:
        for c in closers:
            c.close()
