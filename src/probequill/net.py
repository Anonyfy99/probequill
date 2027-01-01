"""The single place where ProbeQuill opens network connections.

Every TCP/UDP socket in the project is created through :func:`open_tcp` or :func:`open_udp`.
That gives four guarantees in one place:

* **Scope**: ``ScanContext.scope.check_address`` runs before *every* connect.
* **Rate limiting**: a shared token bucket caps new connections per second across all threads.
* **Cancellation**: a shared :class:`threading.Event` stops new connections immediately.
* **Classification**: OS errors are mapped to evidence-based states (see :func:`classify_error`).
"""

from __future__ import annotations

import errno
import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Protocol

from probequill.errors import ScanCancelled
from probequill.models import Endpoint, ScanStats
from probequill.scope import Scope

# errno values that mean "the remote host actively refused" -> port closed.
_REFUSED = {errno.ECONNREFUSED}
# Local routing / reachability failures: the host could not be reached from here.
_UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, errno.ENETDOWN}
# Transient local resource problems worth a retry.
_TRANSIENT = {
    errno.EAGAIN,
    errno.ENOBUFS,
    errno.EADDRNOTAVAIL,
    errno.EMFILE,
    errno.ENFILE,
    errno.EINTR,
}
# Local policy (firewall / sandbox) blocked the connect.
_LOCAL_BLOCK = {errno.EACCES, errno.EPERM}


class RateLimiter:
    """Thread-safe token bucket: at most ``rate`` acquisitions per second (0 = unlimited)."""

    def __init__(self, rate: float, burst: int | None = None) -> None:
        if rate < 0:
            raise ValueError("Rate must be >= 0")
        self.rate = float(rate)
        self.capacity = float(burst if burst is not None else max(1, int(rate // 10) or 1))
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, cancel: threading.Event | None = None) -> None:
        if self.rate <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                self._tokens = min(self.capacity, self._tokens + (now - self._updated) * self.rate)
                self._updated = now
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                wait = (1 - self._tokens) / self.rate
            if cancel is not None:
                if cancel.wait(wait):
                    raise ScanCancelled("Scan cancelled")
            else:
                time.sleep(wait)


class Transport(Protocol):
    """Alternative way to reach an endpoint. Used by the sandbox's in-process network.

    Implementations must raise the same OSErrors a real connect() would, and must never fall
    back to the operating system's network.
    """

    def connect_tcp(self, address: str, port: int, timeout: float) -> socket.socket: ...

    def connect_udp(self, address: str, port: int) -> socket.socket: ...


@dataclass
class ScanContext:
    """Shared, thread-safe state for one run: scope, limits, cancellation, statistics."""

    scope: Scope | None = None
    timeout: float = 1.0
    retries: int = 1
    rate: float = 0.0
    cancel: threading.Event = field(default_factory=threading.Event)
    stats: ScanStats = field(default_factory=ScanStats)
    max_response_bytes: int = 65_536
    transport: Transport | None = None

    def __post_init__(self) -> None:
        if not 0 < self.timeout <= 30:
            raise ValueError("Timeout must be > 0 and <= 30 seconds")
        if not 0 <= self.retries <= 5:
            raise ValueError("Retries must be between 0 and 5")
        self.limiter = RateLimiter(self.rate)
        self._stats_lock = threading.Lock()

    def count(self, name: str, amount: int = 1) -> None:
        with self._stats_lock:
            setattr(self.stats, name, getattr(self.stats, name) + amount)

    def check_cancelled(self) -> None:
        if self.cancel.is_set():
            raise ScanCancelled("Scan cancelled")

    def before_connect(self, address: str) -> None:
        """Run the per-connection gate: cancellation, scope, rate limit."""
        self.check_cancelled()
        if self.scope is not None:
            self.scope.check_address(address)
        self.limiter.acquire(self.cancel)


DEFAULT_CONTEXT_TIMEOUT = 1.0


def default_context(timeout: float = DEFAULT_CONTEXT_TIMEOUT) -> ScanContext:
    """Context used by library callers that do not supply one (no scope guard)."""
    return ScanContext(timeout=timeout, retries=0)


@dataclass(frozen=True)
class ConnectOutcome:
    state: str  # open | closed | unknown
    reason: str
    latency_ms: float | None
    transient: bool = False
    timed_out: bool = False


class SelfConnectError(ConnectionRefusedError):
    """The socket connected to itself (TCP simultaneous open on loopback).

    When no service listens on a loopback port inside the ephemeral range, the kernel can choose
    that same port as the *source* port, and the SYNs meet themselves: connect() succeeds with no
    listener at all. Treating that as "open" is a classic connect-scanner false positive.
    """


def classify_error(exc: BaseException) -> ConnectOutcome:
    """Map a connect() exception to a state with a human-readable, evidence-based reason."""
    if isinstance(exc, SelfConnectError):
        return ConnectOutcome("closed", "No listener (loopback self-connection discarded)", None)
    if isinstance(exc, ConnectionRefusedError):
        return ConnectOutcome("closed", "Connection refused (RST received)", None)
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return ConnectOutcome(
            "unknown",
            "No response before timeout (possibly filtered)",
            None,
            transient=True,
            timed_out=True,
        )
    code = getattr(exc, "errno", None)
    if code in _REFUSED:
        return ConnectOutcome("closed", "Connection refused (RST received)", None)
    if code in _UNREACHABLE:
        name = errno.errorcode.get(code or 0, str(code))
        return ConnectOutcome("unknown", f"Host or network unreachable ({name})", None)
    if code in _LOCAL_BLOCK:
        return ConnectOutcome("unknown", "Connection blocked by local policy (EACCES/EPERM)", None)
    if code in _TRANSIENT:
        name = errno.errorcode.get(code or 0, str(code))
        return ConnectOutcome("unknown", f"Transient local error ({name})", None, transient=True)
    if isinstance(exc, ConnectionResetError):
        return ConnectOutcome("unknown", "Connection reset during handshake", None, transient=True)
    label = errno.errorcode.get(code, str(code)) if code else type(exc).__name__
    return ConnectOutcome("unknown", f"Connection error ({label})", None)


WINDOWS_REFUSAL_DELAY = 3.0


def _report_refusals_quickly(sock: socket.socket) -> None:
    """Make Windows report a refused connection at once. Does nothing on other systems.

    Windows answers an RST by sending the SYN again, twice, 500 ms apart. A closed port therefore
    takes about 2 s to fail, which a shorter timeout would report as "no response". The ioctl turns
    SYN retransmission off for this socket; ``ScanContext.retries`` covers lost packets instead.
    """
    if sys.platform == "win32":
        import ctypes

        sio_tcp_initial_rto = 0x98000011
        # TCP_INITIAL_RTO_PARAMETERS: USHORT Rtt (unspecified), UCHAR MaxSynRetransmissions (none)
        parameters = (ctypes.c_ubyte * 4)(0xFF, 0xFF, 0xFE, 0)
        returned = ctypes.c_ulong()
        # Best effort: Windows versions without this option keep the slower behaviour.
        ctypes.WinDLL("ws2_32").WSAIoctl(
            ctypes.c_size_t(sock.fileno()),
            ctypes.c_ulong(sio_tcp_initial_rto),
            ctypes.byref(parameters),
            ctypes.c_ulong(ctypes.sizeof(parameters)),
            None,
            ctypes.c_ulong(0),
            ctypes.byref(returned),
            None,
            None,
        )


def open_tcp(
    endpoint: Endpoint, port: int, ctx: ScanContext, timeout: float | None = None
) -> socket.socket:
    """Open a TCP connection to the pinned address. Raises OSError/TimeoutError on failure.

    The caller owns the returned socket and must close it (use ``with``).
    """
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid TCP port {port}")
    ctx.before_connect(endpoint.address)
    limit = timeout if timeout is not None else ctx.timeout
    if ctx.transport is not None:
        return ctx.transport.connect_tcp(endpoint.address, port, limit)
    sock = socket.socket(endpoint.family, socket.SOCK_STREAM)
    try:
        sock.settimeout(limit)
        if limit < WINDOWS_REFUSAL_DELAY:
            _report_refusals_quickly(sock)
        try:
            sock.connect((endpoint.address, port))
        except OSError as exc:
            # macOS refuses the self-connection described in SelfConnectError with EINVAL,
            # where Linux completes it. Both mean the same thing: nothing is listening.
            if exc.errno == errno.EINVAL and sock.getsockname()[:2] == (endpoint.address, port):
                raise SelfConnectError(errno.ECONNREFUSED, "TCP self-connection") from exc
            raise
        if is_self_connection(sock):
            raise SelfConnectError(errno.ECONNREFUSED, "TCP self-connection; no listener")
    except BaseException:
        sock.close()
        raise
    return sock


@contextmanager
def hard_deadline(sock: socket.socket, seconds: float) -> Iterator[None]:
    """Abort all I/O on ``sock`` after ``seconds``, however slowly the peer trickles data.

    ``settimeout`` restarts on every received byte, so a hostile server can otherwise hold a
    worker forever by sending one byte at a time. Raises ``TimeoutError`` even if the block
    finished, because data cut off half-way must never be mistaken for a complete answer.
    """
    fired = threading.Event()

    def abort() -> None:
        fired.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    timer = threading.Timer(seconds, abort)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
        if fired.is_set():
            raise TimeoutError(f"no complete answer within {seconds:g} s")


def is_self_connection(sock: socket.socket) -> bool:
    """True if local and remote endpoints are identical (simultaneous open with itself)."""
    try:
        return bool(sock.getsockname()[:2] == sock.getpeername()[:2])
    except OSError:
        return False


def probe_tcp(endpoint: Endpoint, port: int, ctx: ScanContext) -> tuple[ConnectOutcome, int]:
    """Attempt a TCP handshake with retries for transient failures.

    Returns the final outcome and the number of attempts made. The socket is closed
    immediately after the handshake; no application data is sent.
    """
    attempts = 0
    outcome = ConnectOutcome("unknown", "Not attempted", None)
    for attempt in range(ctx.retries + 1):
        if attempt:
            ctx.count("tcp_retries")
            # Small linear backoff; cancellable.
            if ctx.cancel.wait(0.05 * attempt):
                raise ScanCancelled("Scan cancelled")
        attempts += 1
        ctx.count("tcp_attempts")
        started = time.perf_counter()
        try:
            with open_tcp(endpoint, port, ctx):
                elapsed = round((time.perf_counter() - started) * 1000, 2)
                return ConnectOutcome(
                    "open", "TCP handshake completed (SYN-ACK)", elapsed
                ), attempts
        except OSError as exc:
            elapsed = round((time.perf_counter() - started) * 1000, 2)
            classified = classify_error(exc)
            outcome = ConnectOutcome(
                classified.state,
                classified.reason,
                elapsed,
                classified.transient,
                classified.timed_out,
            )
            if outcome.timed_out:
                ctx.count("tcp_timeouts")
            if not outcome.transient:
                break
    return outcome, attempts


def recv_bounded(
    sock: socket.socket, limit: int, timeout: float, stop_after: bytes | None = None
) -> bytes:
    """Read up to ``limit`` bytes until EOF, timeout, or ``stop_after`` appears."""
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + timeout
    while total < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(min(4096, limit - total))
        except TimeoutError:
            break
        except OSError:
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if stop_after is not None and stop_after in b"".join(chunks):
            break
    return b"".join(chunks)


def open_udp(endpoint: Endpoint, port: int, ctx: ScanContext) -> socket.socket:
    """Create a *connected* UDP socket (so ICMP port-unreachable surfaces as ECONNREFUSED)."""
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid UDP port {port}")
    ctx.before_connect(endpoint.address)
    if ctx.transport is not None:
        return ctx.transport.connect_udp(endpoint.address, port)
    sock = socket.socket(endpoint.family, socket.SOCK_DGRAM)
    try:
        sock.connect((endpoint.address, port))
    except BaseException:
        sock.close()
        raise
    return sock
