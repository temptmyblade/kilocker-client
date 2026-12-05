"""Frames of the delegation protocol between L (this client) and C (KiLocker's sealed code)."""
import json
import struct

MAX_FRAME = 4 * 1024 * 1024

HELLO, WELCOME, PING, PONG = 0x01, 0x02, 0x03, 0x04
OPEN, HS_OUT, HS_IN, READY = 0x10, 0x11, 0x12, 0x13
REQUEST, HEAD, KEYSTREAM, MORE, TAG, TAGS, DONE = 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26
CLOSE, ERROR = 0x30, 0x7F
# response meter link, on its own TLS connection to the ticket's meter
M_OPEN, M_DATA, M_PLAIN, M_END, M_RELEASE, M_KEY = 0x40, 0x41, 0x42, 0x43, 0x44, 0x45
M_PERMIT = 0x46     # ask / answer: the meter's permit for one request (a ticket with a permit_key)
NAMES = {v: k for k, v in dict(globals()).items() if k.isupper() and isinstance(v, int) and k != "MAX_FRAME"}


class WireError(Exception):
    pass


def encode(stream, op, obj=None, *parts):
    obj = dict(obj or {})
    if len(parts) > 1 or (parts and "parts" in obj):
        obj["parts"] = [len(p) for p in parts]
    j = json.dumps(obj, separators=(",", ":")).encode()
    payload = b"".join(parts)
    n = 4 + 1 + 2 + len(j) + len(payload)
    if n > MAX_FRAME:
        raise WireError("frame too large")
    return struct.pack("!IIBH", n, stream, op, len(j)) + j + payload


def split_parts(obj, payload):
    if "parts" not in obj:
        return [payload]
    out, off = [], 0
    for n in obj["parts"]:
        out.append(payload[off:off + n])
        off += n
    if off != len(payload):
        raise WireError("parts do not add up")
    return out


async def read_frame(reader):
    """Returns (stream, op, obj, payload). Raises asyncio.IncompleteReadError at EOF."""
    n = struct.unpack("!I", await reader.readexactly(4))[0]
    if not 7 <= n <= MAX_FRAME:
        raise WireError("bad frame length")
    body = await reader.readexactly(n)
    stream, op, jl = struct.unpack("!IBH", body[:7])
    if 7 + jl > n:
        raise WireError("bad JSON length")
    try:
        obj = json.loads(body[7:7 + jl]) if jl else {}
    except ValueError:
        raise WireError("bad JSON")
    if not isinstance(obj, dict):
        raise WireError("JSON must be an object")
    return stream, op, obj, body[7 + jl:]
