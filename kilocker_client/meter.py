"""Ticket mode's response path: the client never holds the response key; the platform's meter does.

In ticket mode KiLocker seals each connection's server-direction traffic secret (`rx_secret`) to the ticket's
meter key (HPKE envelope in READY). The client sends every server byte it reads to the meter (`M_DATA`), the meter
decrypts and returns the plaintext records (`M_PLAIN`), so the platform sees and can count every response.

The client checks the meter afterwards: it keeps the connection's server bytes in a private temp file
and a running SHA-256 of the plaintext records the meter returned; after the connection is closed it asks the meter
for the key (`M_RELEASE` → `M_KEY`), decrypts the kept bytes itself and compares. A meter that changed a byte, or
released a key that does not decrypt them, is reported as `response_mismatch`. Above RETAIN_MAX the bytes are not
kept and the connection is reported "not checked", never "passed".

This module also holds what a platform needs to build a meter: the op numbers (in `wire`), `hpke_info`,
`open_envelope`, `parse_rx`.
"""
import asyncio
import collections
import hashlib
import logging
import os
import shutil
import ssl
import stat
import tempfile

from cryptography.hazmat.primitives import hpke

from . import wire
from .net import keepalive
from .tls import ResponseReader

log = logging.getLogger("kilocker.meter")

HPKE_SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.CHACHA20_POLY1305)
RX_MAGIC = "kilocker-rx/1"
RETAIN_MAX = 64 * 1024 * 1024     # server bytes kept per connection; above → "not checked"
RELEASE_TIMEOUT = 60.0            # seconds the client keeps asking M_RELEASE while the meter says "pending"
RELEASE_RETRY = 0.5               # seconds between M_RELEASE asks while pending
METER_TIMEOUT = 30.0              # seconds for any one meter answer
RESULTS_KEPT = 200                # recent check results kept in memory (bounded)


def hpke_info(tid, conn):
    return f"kilocker-meter/1|{tid}|{conn}".encode()


def rx_plaintext(suite, rx_seq, rx_secret):
    return f"{RX_MAGIC}\nsuite={suite}\nrx_seq={rx_seq}\nrx_secret={rx_secret.hex()}\n".encode()


def parse_rx(data):
    """-> (suite, rx_seq, rx_secret bytes) from the exact envelope plaintext."""
    lines = data.decode("ascii").split("\n")
    if len(lines) != 5 or lines[0] != RX_MAGIC or lines[4] != "":
        raise ValueError("not a kilocker-rx/1 plaintext")
    kv = dict(ln.split("=", 1) for ln in lines[1:4])
    suite, seq, secret = kv["suite"], int(kv["rx_seq"]), bytes.fromhex(kv["rx_secret"])
    if rx_plaintext(suite, seq, secret) != data:
        raise ValueError("rx plaintext not canonical")
    return suite, seq, secret


def open_envelope(meter_private, tid, conn, envelope):
    """For a meter: the envelope from READY (enc ‖ ciphertext, RFC 9180 base mode) → (suite, rx_seq, rx_secret)."""
    return parse_rx(HPKE_SUITE.decrypt(envelope, meter_private, hpke_info(tid, conn)))


# --- the private directory for kept server bytes ----------------------------------------------------

def default_retain_base():
    uid = os.getuid() if hasattr(os, "getuid") else os.environ.get("USERNAME", "user")
    return os.path.join(tempfile.gettempdir(), f"kilocker-retain-{uid}")


def private_dir(base):
    """Create (0700) or check `base`: ours, not a symlink, no access for group/others."""
    os.makedirs(base, mode=0o700, exist_ok=True)
    st = os.lstat(base)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"{base}: not a directory")
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            raise RuntimeError(f"{base}: owned by another user")
        if st.st_mode & 0o077:
            os.chmod(base, 0o700)
    return base


def purge_retain(base):
    """At start: delete everything a previous run left (crash, kill)."""
    private_dir(base)
    for name in os.listdir(base):
        p = os.path.join(base, name)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                os.unlink(p)
            except OSError:
                pass


class Retained:
    """One connection's server bytes (file) and the running hash of the meter's plaintext records."""

    def __init__(self, directory, name):
        self.path = os.path.join(directory, name)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        self._f = os.fdopen(fd, "wb")
        self.size = 0
        self.over = False
        self.records = 0
        self._h = hashlib.sha256()

    def add_wire(self, data):
        if self.over or not data:
            return
        if self.size + len(data) > RETAIN_MAX:
            self.over = True
            self.discard()
            return
        self._f.write(data)
        self.size += len(data)

    def add_plain(self, record):
        self._h.update(len(record).to_bytes(4, "big") + record)
        self.records += 1

    def check(self, suite, rx_seq, rx_secret):
        """-> ("passed" | "mismatch" | "not_checked", reason). Deletes the file."""
        try:
            if self.over:
                return "not_checked", f"over RETAIN_MAX ({RETAIN_MAX} bytes)"
            self._f.close()
            with open(self.path, "rb") as f:
                data = f.read()
            h, n = hashlib.sha256(), 0
            try:
                r = ResponseReader(suite, rx_secret, rx_seq)
                r.feed(data)
                for pt in r.records():
                    h.update(len(pt).to_bytes(4, "big") + pt)
                    n += 1
            except Exception as e:
                return "mismatch", f"the released key does not decrypt the server bytes ({type(e).__name__})"
            if n != self.records or h.digest() != self._h.digest():
                return "mismatch", f"meter plaintext differs from the server's ({self.records} vs {n} records)"
            return "passed", f"{n} records"
        finally:
            self.discard()

    def discard(self):
        try:
            self._f.close()
        except Exception:
            pass
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


# --- the link to the meter ----------------------------------------------------------------------------

class MeterError(Exception):
    """`fatal`: what the meter's ERROR frame said (absent: fatal); a lost link and a meter that breaks the
    protocol are fatal."""

    def __init__(self, code, message="", fatal=True):
        super().__init__(f"{code}: {message}" if message else code)
        self.code, self.message, self.fatal = code, message, fatal


class MeterLink:
    """One TLS connection to a meter, multiplexed by stream id (the delegated connection's id)."""

    def __init__(self, host, port, ca=None):
        self.host, self.port, self.ca = host, port, ca
        self._writer = None
        self._queues = {}
        self._lock = asyncio.Lock()
        self._task = None

    async def connect(self):
        async with self._lock:
            if self._writer is not None and not self._writer.is_closing():
                return
            ctx = ssl.create_default_context(cafile=self.ca) if self.ca else ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            r, w = await asyncio.wait_for(asyncio.open_connection(self.host, self.port, ssl=ctx,
                                                                  server_hostname=self.host), METER_TIMEOUT)
            keepalive(w)
            self._writer = w
            self._task = asyncio.create_task(self._read_loop(r))

    async def _read_loop(self, reader):
        try:
            while True:
                sid, op, obj, payload = await wire.read_frame(reader)
                q = self._queues.get(sid)
                if q is not None:
                    q.put_nowait((op, obj, payload))
        except Exception as e:
            for q in self._queues.values():
                q.put_nowait((None, {"code": "meter_lost", "message": str(e)}, b""))
        finally:
            self._writer = None

    def stream(self, sid):
        self._queues[sid] = asyncio.Queue()

    def forget(self, sid):
        self._queues.pop(sid, None)

    async def send(self, sid, op, obj=None, *parts):
        if self._writer is None:
            await self.connect()
        self._writer.write(wire.encode(sid, op, obj, *parts))
        await self._writer.drain()

    async def ask(self, sid, op, obj=None, *parts, expect):
        await self.send(sid, op, obj, *parts)
        rop, robj, payload = await asyncio.wait_for(self._queues[sid].get(), METER_TIMEOUT)
        if rop == wire.ERROR or rop is None:
            raise MeterError(robj.get("code", "meter_error"), robj.get("message", ""),
                             fatal=rop is None or robj.get("fatal") is not False)
        if rop != expect:
            raise MeterError("protocol_violation", f"meter sent {wire.NAMES.get(rop, rop)}")
        return robj, payload

    async def close(self):
        if self._writer is not None:
            self._writer.close()
        if self._task:
            self._task.cancel()


class MeteredReader:
    """Stands in for tls.ResponseReader on a ticket-mode connection: plaintext comes from the meter."""

    def __init__(self, link, sid, retained):
        self.link, self.sid, self.retained = link, sid, retained
        self.closed = False
        self.peer_requested_update = False
        self._plain = collections.deque()

    async def feed(self, data):
        self.retained.add_wire(data)
        obj, payload = await self.link.ask(self.sid, wire.M_DATA, {}, data, expect=wire.M_PLAIN)
        lens = obj.get("recs", [])
        if not isinstance(lens, list) or sum(lens) != len(payload) or any(
                not isinstance(n, int) or n < 0 for n in lens):
            raise MeterError("protocol_violation", "bad M_PLAIN")
        off = 0
        for n in lens:
            rec = payload[off:off + n]
            off += n
            self.retained.add_plain(rec)
            self._plain.append(rec)
        self.closed = self.closed or bool(obj.get("closed"))
        self.peer_requested_update = self.peer_requested_update or bool(obj.get("update_requested"))

    def records(self):
        while self._plain:
            yield self._plain.popleft()


class Checks:
    """Counters and recent results of the meter checks (sidecar log and /healthz)."""

    def __init__(self):
        self.counts = {"passed": 0, "mismatch": 0, "not_checked": 0}
        self.recent = collections.deque(maxlen=RESULTS_KEPT)

    def record(self, conn, host, result, reason):
        self.counts[result] += 1
        self.recent.append({"conn": conn, "host": host, "result": result, "reason": reason})
        if result == "mismatch":
            log.error("response_mismatch conn=%s host=%s: %s", conn, host, reason)
        else:
            log.info("response check %s conn=%s host=%s: %s", result, conn, host, reason)


async def release_and_check(link, sid, conn, host, suite, rx_seq, retained, checks, timeout=RELEASE_TIMEOUT):
    """After the connection is closed: M_RELEASE until the meter answers (or refuses / times out), then compare.
    suite and rx_seq come from KiLocker's READY; only rx_secret is taken from the meter."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    try:
        while True:
            try:
                obj, payload = await link.ask(sid, wire.M_RELEASE, {}, expect=wire.M_KEY)
                break
            except MeterError as e:
                if e.code == "release_pending" and loop.time() + RELEASE_RETRY < deadline:
                    await asyncio.sleep(RELEASE_RETRY)
                    continue
                checks.record(conn, host, "not_checked", f"meter did not release the key: {e}")
                retained.discard()
                return
            except (asyncio.TimeoutError, OSError, ssl.SSLError) as e:
                checks.record(conn, host, "not_checked", f"meter unreachable: {e!r}")
                retained.discard()
                return
        try:
            rx_secret = bytes.fromhex(obj["rx_secret"])
        except (KeyError, TypeError, ValueError):
            checks.record(conn, host, "mismatch", "meter sent a malformed M_KEY")
            retained.discard()
            return
        checks.record(conn, host, *retained.check(suite, rx_seq, rx_secret))
    finally:
        link.forget(sid)
