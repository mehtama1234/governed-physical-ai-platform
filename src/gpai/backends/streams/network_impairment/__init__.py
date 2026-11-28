"""Deterministic localhost TCP network impairment proxy for HIL fault injection."""

from gpai.backends.streams.network_impairment.proxy import (
    ImpairmentProfile,
    ProxyStats,
    TCPImpairmentProxy,
)

__all__ = [
    "ImpairmentProfile",
    "ProxyStats",
    "TCPImpairmentProxy",
]
