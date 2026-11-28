"""Coupled 2-axis conveyor + diverter mechanical and motor thermal digital twin."""

from gpai.backends.streams.thermal_plant.plant import (
    CoupledConveyorThermalPlant,
    ThermalPlantConfig,
    ThermalPlantState,
)

__all__ = [
    "CoupledConveyorThermalPlant",
    "ThermalPlantConfig",
    "ThermalPlantState",
]
