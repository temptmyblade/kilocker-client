"""TCP keepalive on every connection the client opens or accepts, and on the service's side of the link.

While a provider computes a long non-streamed answer, nothing crosses the provider connection or the link to
KiLocker, sometimes for many minutes. Devices on the path that forget silent flows (NAT gateways, firewalls,
connection tracking; AWS's are 350 s) then drop the answer when it finally comes. A keepalive probe answered by
the peer every KEEPALIVE_IDLE seconds keeps the flow known. A peer that stopped answering is noticed after
KEEPALIVE_IDLE + KEEPALIVE_COUNT * KEEPALIVE_INTERVAL seconds (210 s): the next read fails with ETIMEDOUT,
which Python raises as the built-in TimeoutError (errno set, unlike asyncio's own timeouts).
"""
import logging
import socket

log = logging.getLogger("kilocker.net")

# Seconds of silence before the first probe; seconds between unanswered probes; unanswered probes before the
# connection counts as dead. Well under the 350 s idle limits on AWS.
KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, KEEPALIVE_COUNT = 60, 30, 5

# The TCP options for those three numbers, where this platform has them. Linux and Windows (10 1709 and later)
# name the first TCP_KEEPIDLE; macOS names it TCP_KEEPALIVE.
_IDLE = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)
OPTIONS = tuple((name, opt, value) for name, opt, value in (
    ("idle", _IDLE, KEEPALIVE_IDLE),
    ("interval", getattr(socket, "TCP_KEEPINTVL", None), KEEPALIVE_INTERVAL),
    ("count", getattr(socket, "TCP_KEEPCNT", None), KEEPALIVE_COUNT)) if opt is not None)

_warned = set()


def keepalive(writer):
    """Turn keepalive on for the socket under an asyncio StreamWriter (plain TCP or TLS). Best effort: an option
    the platform refuses is logged once and the connection is used as it is (the system's defaults apply)."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    if len(OPTIONS) < 3 and "missing" not in _warned:
        _warned.add("missing")
        log.warning("this platform sets only %s of the keepalive timings; the system's defaults apply to the rest",
                    [n for n, _, _ in OPTIONS] or "none")
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for name, opt, value in OPTIONS:
            sock.setsockopt(socket.IPPROTO_TCP, opt, value)
    except OSError as e:
        if type(e).__name__ not in _warned:
            _warned.add(type(e).__name__)
            log.warning("TCP keepalive not fully set on this platform (%s); the system's defaults apply", e)
