"""Shared exact TCP stream framing helpers preventing short-read/write bugs."""

from __future__ import annotations

import socket


def recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly size bytes from sock or raise ConnectionError on premature EOF."""
    if size < 0:
        raise ValueError("size must be non-negative")
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError(f"unexpected EOF after {len(buf)}/{size} bytes")
        buf.extend(chunk)
    return bytes(buf)


def send_all(sock: socket.socket, data: bytes) -> None:
    """Reliably write all bytes to sock."""
    sock.sendall(data)
