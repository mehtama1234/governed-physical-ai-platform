"""Layer 4: Swappable execution backends (Physics Twin & Threaded Modbus TCP HIL)."""

from gpai.backends.base import ExecutionBackend
from gpai.backends.modbus_hil import ModbusHILBackend, ModbusTCPServer
from gpai.backends.physics_twin import PhysicsTwinBackend

__all__ = [
    "ExecutionBackend",
    "ModbusHILBackend",
    "ModbusTCPServer",
    "PhysicsTwinBackend",
]
