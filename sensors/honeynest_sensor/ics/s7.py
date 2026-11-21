"""Minimal, defensive S7comm PDU parser for logging what a client asked the "PLC" to do.

Input is the raw S7 PDU (after TPKT/COTP), attacker-controlled. Every access is bounds-checked;
malformed input yields an ``s7.other`` observation instead of an exception.

Header (job / userdata): 0x32 | ROSCTR | 2B reserved | 2B PDU ref | 2B param len | 2B data len
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

ROSCTR_JOB = 0x01
ROSCTR_USERDATA = 0x07

FUNC_NAMES = {
    0xF0: "setup",
    0x04: "read",
    0x05: "write",
    0x1A: "download",  # request download (block -> PLC)
    0x1B: "download",
    0x1C: "download",
    0x1D: "upload",  # start upload (PLC -> client): exfiltrating logic
    0x1E: "upload",
    0x1F: "upload",
    0x28: "plc_control",
    0x29: "cpu_stop",
}

AREAS = {
    0x81: "I",  # process inputs
    0x82: "Q",  # process outputs
    0x83: "M",  # merkers / flags
    0x84: "DB",
    0x1C: "C",  # counters
    0x1D: "T",  # timers
}

USERDATA_GROUPS = {
    1: "programmer",
    2: "cyclic",
    3: "block_info",
    4: "szl",
    5: "security",
    7: "clock",
}

MAX_ITEMS = 20


@dataclass
class S7Observation:
    event_type: str
    function: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


def _u16(b: bytes, off: int) -> int:
    return int(struct.unpack_from(">H", b, off)[0])


def _items(params: bytes) -> list[dict[str, Any]]:
    """Parse S7ANY variable specs (read/write var)."""
    out: list[dict[str, Any]] = []
    if len(params) < 2:
        return out
    count = min(params[1], MAX_ITEMS)
    off = 2
    for _ in range(count):
        if off + 12 > len(params) or params[off] != 0x12:
            break
        spec_len = params[off + 1]
        if spec_len != 0x0A or params[off + 2] != 0x10:
            off += 2 + spec_len
            continue
        transport = params[off + 3]
        length = _u16(params, off + 4)
        db = _u16(params, off + 6)
        area = params[off + 8]
        addr = int.from_bytes(params[off + 9 : off + 12], "big")
        out.append(
            {
                "area": AREAS.get(area, f"0x{area:02x}"),
                "db": db if area == 0x84 else None,
                "start": addr >> 3,
                "bit": addr & 0x7,
                "length": length,
                "transport": transport,
            }
        )
        off += 12
    return out


def _write_values(data: bytes, n_items: int) -> list[str]:
    """Hex of the first bytes written per item (capped)."""
    vals: list[str] = []
    off = 0
    for _ in range(min(n_items, MAX_ITEMS)):
        if off + 4 > len(data):
            break
        tsize = data[off + 1]
        length = _u16(data, off + 2)
        nbytes = (length + 7) // 8 if tsize in (0x03, 0x04, 0x05) else length  # bit lengths
        chunk = data[off + 4 : off + 4 + nbytes]
        vals.append(chunk[:32].hex())
        off += 4 + nbytes + (nbytes % 2)  # items are padded to even length
    return vals


def _ascii(b: bytes) -> str | None:
    return b.decode() if b and all(32 <= c < 127 for c in b) else None


def _pi_service(params: bytes) -> str | None:
    """PI service name (e.g. ``P_PROGRAM``) from PLC STOP (0x29) / PLC CONTROL (0x28) params.

    0x29: func | 5 bytes | len | name
    0x28: func | 7 bytes | param-block len (2) | param block | len | name
    """
    if not params:
        return None
    if params[0] == 0x29 and len(params) >= 7:
        n = params[6]
        return _ascii(params[7 : 7 + n])
    if params[0] == 0x28 and len(params) >= 10:
        off = 10 + _u16(params, 8)
        if off < len(params):
            n = params[off]
            return _ascii(params[off + 1 : off + 1 + n])
    return None


def _addr_text(it: dict[str, Any]) -> str:
    base = f"DB{it['db']}.DBB{it['start']}" if it["area"] == "DB" else f"{it['area']}{it['start']}"
    return f"{base} len={it['length']}"


def parse_s7(pdu: bytes) -> S7Observation:
    if len(pdu) < 10 or pdu[0] != 0x32:
        return S7Observation(
            "s7.other", "malformed", "non-S7 or truncated PDU", {"bytes": pdu[:32].hex()}
        )
    rosctr = pdu[1]
    plen, dlen = _u16(pdu, 6), _u16(pdu, 8)
    hdr = 10
    params = pdu[hdr : hdr + plen]
    data = pdu[hdr + plen : hdr + plen + dlen]

    if rosctr == ROSCTR_USERDATA:
        group = (params[5] & 0x0F) if len(params) > 6 else -1
        sub = params[6] if len(params) > 6 else -1
        gname = USERDATA_GROUPS.get(group, f"group{group}")
        if gname == "szl":
            szl_id = _u16(data, 4) if len(data) >= 8 else None
            return S7Observation(
                "s7.szl_read", "szl", f"read SZL 0x{(szl_id or 0):04x}", {"szl_id": szl_id}
            )
        et = "s7.other"
        return S7Observation(
            et,
            gname,
            f"userdata {gname} sub=0x{sub & 0xFF:02x}",
            {"group": gname, "subfunction": sub},
        )

    if rosctr != ROSCTR_JOB or not params:
        return S7Observation("s7.other", f"rosctr{rosctr}", f"ROSCTR 0x{rosctr:02x}", {})

    func = params[0]
    name = FUNC_NAMES.get(func, f"0x{func:02x}")
    if func == 0xF0:
        pdu_len = _u16(params, 6) if len(params) >= 8 else None
        return S7Observation(
            "s7.setup", name, f"setup communication pdu={pdu_len}", {"pdu_length": pdu_len}
        )
    if func == 0x04:
        items = _items(params)
        text = ", ".join(_addr_text(i) for i in items[:4]) or "?"
        return S7Observation("s7.read", name, f"read {text}", {"items": items})
    if func == 0x05:
        items = _items(params)
        values = _write_values(data, len(items))
        text = ", ".join(_addr_text(i) for i in items[:4]) or "?"
        return S7Observation(
            "s7.write",
            name,
            f"write {text} = {' '.join(values[:2])}",
            {"items": items, "values": values},
        )
    if func == 0x29:
        svc = _pi_service(params)
        return S7Observation("s7.cpu_stop", name, f"PLC STOP ({svc or 'n/a'})", {"service": svc})
    if func == 0x28:
        svc = _pi_service(params)
        # PI services: P_PROGRAM = (warm/hot) start; _INSE/_DELE = insert/delete blocks.
        et = "s7.cpu_start" if svc in ("P_PROGRAM", None) else "s7.other"
        return S7Observation(et, name, f"PLC control {svc or 'n/a'}", {"service": svc})
    if func in (0x1A, 0x1B, 0x1C):
        return S7Observation("s7.download", name, "block download", {"function": func})
    if func in (0x1D, 0x1E, 0x1F):
        return S7Observation("s7.upload", name, "block upload", {"function": func})
    return S7Observation("s7.other", name, f"function 0x{func:02x}", {"function": func})
