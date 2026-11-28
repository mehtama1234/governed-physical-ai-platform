"""Deterministic localhost TCP network impairment proxy for HIL fault injection.

Sits transparently between a TCP client (such as ``ModbusHILBackend``) and a
localhost TCP server (such as ``ModbusTCPServer``) to inject reproducible:
- Latency jitter (``min_delay_ms`` .. ``max_delay_ms``)
- Deterministic connection / packet drop rate (``drop_rate``)
- Simulated half-open TCP stall timeouts (``stall_rate``, ``stall_timeout_s``)

All blocking waits use ``threading.Event.wait`` and finite socket timeouts so
``close()`` always terminates promptly with zero deadlocks.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
import socket
import threading
import time


@dataclass(frozen=True)
class ImpairmentProfile:
    """Immutable fault-injection profile for ``TCPImpairmentProxy``."""

    min_delay_ms: float = 0.0
    max_delay_ms: float = 0.0
    drop_rate: float = 0.0
    stall_rate: float = 0.0
    stall_timeout_s: float = 1.0
    seed: int = 0
    apply_delay_both_directions: bool = False

    def __post_init__(self) -> None:
        if self.min_delay_ms < 0.0 or self.max_delay_ms < 0.0:
            raise ValueError("min_delay_ms and max_delay_ms must be >= 0")
        if self.max_delay_ms < self.min_delay_ms:
            raise ValueError("max_delay_ms must be >= min_delay_ms")
        if not (0.0 <= self.drop_rate <= 1.0):
            raise ValueError("drop_rate must be in [0.0, 1.0]")
        if not (0.0 <= self.stall_rate <= 1.0):
            raise ValueError("stall_rate must be in [0.0, 1.0]")
        if self.stall_timeout_s < 0.0:
            raise ValueError("stall_timeout_s must be >= 0")


@dataclass(frozen=True)
class ProxyStats:
    """Thread-safe snapshot of ``TCPImpairmentProxy`` traffic and fault counters."""

    connections_accepted: int = 0
    connections_active: int = 0
    connections_dropped: int = 0
    connections_stalled: int = 0
    bytes_client_to_upstream: int = 0
    bytes_upstream_to_client: int = 0
    chunks_forwarded: int = 0
    chunks_dropped: int = 0
    total_injected_delay_ms: float = 0.0


def _safe_shutdown(sock: socket.socket, how: int) -> None:
    try:
        sock.shutdown(how)
    except OSError:
        pass


def _safe_close(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _configure_nodelay(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


class TCPImpairmentProxy:
    """Deterministic localhost TCP proxy with latency, drop, and stall injection."""

    def __init__(
        self,
        *,
        upstream_host: str = "127.0.0.1",
        upstream_port: int,
        profile: ImpairmentProfile | None = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        socket_timeout_s: float = 0.1,
        upstream_connect_timeout_s: float = 2.0,
        buffer_size: int = 4096,
        auto_start: bool = True,
    ) -> None:
        if upstream_port <= 0 or upstream_port > 65535:
            raise ValueError("upstream_port must be in 1..65535")
        if socket_timeout_s <= 0.0:
            raise ValueError("socket_timeout_s must be > 0")
        if upstream_connect_timeout_s <= 0.0:
            raise ValueError("upstream_connect_timeout_s must be > 0")
        if buffer_size <= 0:
            raise ValueError("buffer_size must be > 0")

        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.host = listen_host
        self._requested_port = int(listen_port)
        self.port = 0
        self._socket_timeout_s = float(socket_timeout_s)
        self._upstream_connect_timeout_s = float(upstream_connect_timeout_s)
        self._buffer_size = int(buffer_size)

        self._profile = profile or ImpairmentProfile()
        self._rng = random.Random(self._profile.seed)

        self._lock = threading.Lock()
        self._rng_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._started = False
        self._closed = False

        self._listen_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._active_sockets: set[socket.socket] = set()
        self._worker_threads: set[threading.Thread] = set()

        # Mutable counters protected by self._lock
        self._connections_accepted = 0
        self._connections_active = 0
        self._connections_dropped = 0
        self._connections_stalled = 0
        self._bytes_client_to_upstream = 0
        self._bytes_upstream_to_client = 0
        self._chunks_forwarded = 0
        self._chunks_dropped = 0
        self._total_injected_delay_ms = 0.0

        if auto_start:
            self.start()

    @property
    def profile(self) -> ImpairmentProfile:
        with self._lock:
            return self._profile

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._started and not self._closed

    @property
    def stats(self) -> ProxyStats:
        with self._lock:
            return ProxyStats(
                connections_accepted=self._connections_accepted,
                connections_active=self._connections_active,
                connections_dropped=self._connections_dropped,
                connections_stalled=self._connections_stalled,
                bytes_client_to_upstream=self._bytes_client_to_upstream,
                bytes_upstream_to_client=self._bytes_upstream_to_client,
                chunks_forwarded=self._chunks_forwarded,
                chunks_dropped=self._chunks_dropped,
                total_injected_delay_ms=round(self._total_injected_delay_ms, 4),
            )

    def set_profile(self, profile: ImpairmentProfile) -> None:
        """Atomically replace the impairment profile and re-seed the RNG."""
        with self._lock:
            self._profile = profile
        with self._rng_lock:
            self._rng = random.Random(profile.seed)

    def reset_stats(self) -> None:
        """Reset cumulative traffic and fault counters."""
        with self._lock:
            self._connections_accepted = 0
            self._connections_dropped = 0
            self._connections_stalled = 0
            self._bytes_client_to_upstream = 0
            self._bytes_upstream_to_client = 0
            self._chunks_forwarded = 0
            self._chunks_dropped = 0
            self._total_injected_delay_ms = 0.0

    def start(self) -> None:
        """Bind the listening socket and start the background accept thread."""
        with self._lock:
            if self._started:
                return
            if self._closed:
                raise RuntimeError("cannot restart a closed TCPImpairmentProxy")
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self._requested_port))
            sock.listen(64)
            sock.settimeout(0.05)
            self._listen_sock = sock
            self.port = int(sock.getsockname()[1])
            self._stop_event.clear()
            self._started = True
            self._accept_thread = threading.Thread(
                target=self._accept_loop,
                name=f"tcp-impairment-accept-{self.port}",
                daemon=True,
            )
            self._accept_thread.start()

    def close(self) -> None:
        """Stop accepting connections, unblock all active/stalled sockets, and join threads."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()
            listen_sock = self._listen_sock
            self._listen_sock = None
            active_sockets = list(self._active_sockets)
            accept_thread = self._accept_thread
            worker_threads = list(self._worker_threads)

        if listen_sock is not None:
            _safe_shutdown(listen_sock, socket.SHUT_RDWR)
            _safe_close(listen_sock)

        for sock in active_sockets:
            _safe_shutdown(sock, socket.SHUT_RDWR)
            _safe_close(sock)

        if accept_thread is not None and accept_thread is not threading.current_thread():
            accept_thread.join(timeout=2.0)

        for thread in worker_threads:
            if thread is not threading.current_thread():
                thread.join(timeout=2.0)

    def __enter__(self) -> TCPImpairmentProxy:
        if not self.is_running:
            self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _register_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_sockets.add(sock)

    def _unregister_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_sockets.discard(sock)

    def _draw_connection_action(self, profile: ImpairmentProfile) -> str:
        """Deterministically choose 'stall', 'drop', or 'forward' for a connection."""
        with self._rng_lock:
            if profile.stall_rate > 0.0 and (
                profile.stall_rate >= 1.0 or self._rng.random() < profile.stall_rate
            ):
                return "stall"
            if profile.drop_rate > 0.0 and (
                profile.drop_rate >= 1.0 or self._rng.random() < profile.drop_rate
            ):
                return "drop"
        return "forward"

    def _sample_delay_ms(self, profile: ImpairmentProfile) -> float:
        if profile.max_delay_ms <= 0.0:
            return 0.0
        if profile.min_delay_ms == profile.max_delay_ms:
            return profile.min_delay_ms
        with self._rng_lock:
            return self._rng.uniform(profile.min_delay_ms, profile.max_delay_ms)

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            listen_sock = self._listen_sock
            if listen_sock is None:
                return
            try:
                client_sock, _addr = listen_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return

            if self._stop_event.is_set():
                _safe_close(client_sock)
                return

            _configure_nodelay(client_sock)
            self._register_socket(client_sock)

            worker = threading.Thread(
                target=self._handle_client,
                args=(client_sock,),
                name=f"tcp-impairment-conn-{self.port}",
                daemon=True,
            )
            with self._lock:
                if self._closed:
                    self._active_sockets.discard(client_sock)
                    _safe_close(client_sock)
                    return
                self._worker_threads.add(worker)
            worker.start()

    def _handle_stall(self, client_sock: socket.socket, profile: ImpairmentProfile) -> None:
        """Simulate a half-open TCP stall without touching the upstream server."""
        with self._lock:
            self._connections_stalled += 1
        deadline = time.monotonic() + profile.stall_timeout_s
        poll_s = min(0.05, self._socket_timeout_s)
        client_sock.settimeout(poll_s)
        while not self._stop_event.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return
            try:
                chunk = client_sock.recv(self._buffer_size)
                if not chunk:
                    return
                with self._lock:
                    self._chunks_dropped += 1
            except TimeoutError:
                continue
            except OSError:
                return

    def _handle_client(self, client_sock: socket.socket) -> None:
        upstream_sock: socket.socket | None = None
        current = threading.current_thread()
        with self._lock:
            self._connections_accepted += 1
            self._connections_active += 1
            profile = self._profile

        try:
            action = self._draw_connection_action(profile)
            if action == "stall":
                self._handle_stall(client_sock, profile)
                return
            if action == "drop":
                with self._lock:
                    self._connections_dropped += 1
                    self._chunks_dropped += 1
                return

            try:
                upstream_sock = socket.create_connection(
                    (self.upstream_host, self.upstream_port),
                    timeout=self._upstream_connect_timeout_s,
                )
            except OSError:
                with self._lock:
                    self._connections_dropped += 1
                return

            _configure_nodelay(upstream_sock)
            self._register_socket(upstream_sock)

            peer_thread = threading.Thread(
                target=self._relay,
                args=(upstream_sock, client_sock, False, profile),
                name=f"tcp-impairment-u2c-{self.port}",
                daemon=True,
            )
            with self._lock:
                self._worker_threads.add(peer_thread)
            peer_thread.start()

            try:
                self._relay(client_sock, upstream_sock, True, profile)
            finally:
                peer_thread.join(timeout=2.0)
                with self._lock:
                    self._worker_threads.discard(peer_thread)
        finally:
            self._unregister_socket(client_sock)
            _safe_shutdown(client_sock, socket.SHUT_RDWR)
            _safe_close(client_sock)
            if upstream_sock is not None:
                self._unregister_socket(upstream_sock)
                _safe_shutdown(upstream_sock, socket.SHUT_RDWR)
                _safe_close(upstream_sock)
            with self._lock:
                self._connections_active = max(0, self._connections_active - 1)
                self._worker_threads.discard(current)

    def _relay(
        self,
        src: socket.socket,
        dst: socket.socket,
        is_client_to_upstream: bool,
        profile: ImpairmentProfile,
    ) -> None:
        src.settimeout(self._socket_timeout_s)
        dst.settimeout(self._socket_timeout_s)
        inject_delay = is_client_to_upstream or profile.apply_delay_both_directions

        while not self._stop_event.is_set():
            try:
                data = src.recv(self._buffer_size)
            except TimeoutError:
                continue
            except OSError:
                return

            if not data:
                _safe_shutdown(dst, socket.SHUT_WR)
                return

            if inject_delay:
                delay_ms = self._sample_delay_ms(profile)
                if delay_ms > 0.0:
                    interrupted = self._stop_event.wait(timeout=delay_ms / 1000.0)
                    with self._lock:
                        self._total_injected_delay_ms += delay_ms
                    if interrupted:
                        return

            try:
                dst.sendall(data)
            except OSError:
                return

            with self._lock:
                self._chunks_forwarded += 1
                if is_client_to_upstream:
                    self._bytes_client_to_upstream += len(data)
                else:
                    self._bytes_upstream_to_client += len(data)
