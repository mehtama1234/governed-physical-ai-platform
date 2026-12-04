"""USDCraft v2 (arXiv:2612.03411) Simulation-Free Physics-Typed Stability Gate.

Implements deterministic, simulation-free solver compilation rules and static validation
checks for physics-typed OpenUSD parts (rigid, rod, shell, volume) before launching a
simulator or training robot policies:
  - Eq. 1 (Rod Armature Stability): Pi_omega = dt * sqrt(k / a) <= 0.5  <=>  a >= 4 * k * dt^2
  - Eq. 2 (Shell Bending Length):   D = E * t^3 / (12 * (1 - nu^2)), L_b = (D / (rho_A * g))^(1/3),
                                    Pi_b = L_b / L >= 0.3 => 128 solver iterations (else 16)
  - Eq. 3 (Static Validation):      V = {(c, Pi_c) | Pi_c(P) not in I_c}, e.g., freestanding
                                    cloth collapse check Pi_c = H_c / L_b <= 10.0.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Literal

PartType = Literal["rigid", "rod", "shell", "volume"]
CouplingKind = Literal["joint", "sew", "pin_rigid", "pin_overlap", "closed_loop_rod"]


@dataclass(frozen=True)
class PhysicsTypedPart:
    name: str
    part_type: PartType
    youngs_modulus_pa: float = 1e6
    radius_m: float = 0.005
    linear_density_kg_m: float = 0.05
    thickness_m: float = 0.001
    areal_density_kg_m2: float = 0.3
    poisson_ratio: float = 0.3
    extent_m: float = 0.3
    standing_height_m: float = 0.0
    unsupported: bool = False


@dataclass(frozen=True)
class PartCoupling:
    part_a: str
    part_b: str
    kind: CouplingKind
    pin_margin_mm: float = 4.0


@dataclass(frozen=True)
class CompiledPartSolverSettings:
    name: str
    part_type: PartType
    armature: float | None = None
    segment_length_m: float | None = None
    bending_stiffness_ei: float | None = None
    bending_length_m: float | None = None
    solver_iterations: int = 16
    dimensionless_numbers: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class StaticValidationDiagnostic:
    part_name: str
    check_id: str
    severity: Literal["error", "warning"]
    dimensionless_value: float
    admissible_range: str
    message: str


@dataclass(frozen=True)
class USDCraftValidationReport:
    schema: str
    asset_name: str
    dt_s: float
    valid: bool
    compiled_parts: list[CompiledPartSolverSettings]
    diagnostics: list[StaticValidationDiagnostic]
    physical_execution_authorized: bool = False


def validate_physics_typed_asset(
    *,
    asset_name: str,
    parts: list[PhysicsTypedPart],
    couplings: list[PartCoupling] | None = None,
    dt_s: float = 1.0 / 120.0,
    gravity_mps2: float = 9.81,
) -> USDCraftValidationReport:
    """Compile solver stability rules (Eq. 1–2) and run simulation-free validation (Eq. 3)."""
    if dt_s <= 0.0 or not math.isfinite(dt_s):
        raise ValueError("dt_s must be finite and positive")

    compiled: list[CompiledPartSolverSettings] = []
    diags: list[StaticValidationDiagnostic] = []
    part_map = {p.name: p for p in parts}

    for p in parts:
        if p.youngs_modulus_pa <= 0.0 or not math.isfinite(p.youngs_modulus_pa):
            diags.append(
                StaticValidationDiagnostic(
                    part_name=p.name,
                    check_id="non_positive_modulus",
                    severity="error",
                    dimensionless_value=p.youngs_modulus_pa,
                    admissible_range="(0, inf)",
                    message=f"Part {p.name!r} has invalid Young's modulus E={p.youngs_modulus_pa}",
                )
            )
            continue

        if p.part_type == "rod":
            # Eq. 1: EI = E * pi * r^4 / 4, l = 0.5 * (EI / (lambda * g))^(1/3), k = EI / l, a = 4 * k * dt^2
            ei = p.youngs_modulus_pa * math.pi * (p.radius_m ** 4) / 4.0
            grav_len = (ei / max(p.linear_density_kg_m * gravity_mps2, 1e-12)) ** (1.0 / 3.0)
            seg_len = max(0.5 * grav_len, 1e-4)
            k = ei / seg_len
            armature = 4.0 * k * (dt_s ** 2)
            pi_omega = dt_s * math.sqrt(k / max(armature, 1e-18))
            compiled.append(
                CompiledPartSolverSettings(
                    name=p.name,
                    part_type="rod",
                    armature=round(armature, 12),
                    segment_length_m=round(seg_len, 8),
                    bending_stiffness_ei=round(ei, 12),
                    solver_iterations=32,
                    dimensionless_numbers={"pi_omega": round(pi_omega, 6)},
                )
            )
            if pi_omega > 0.5 + 1e-9:
                diags.append(
                    StaticValidationDiagnostic(
                        part_name=p.name,
                        check_id="rod_armature_instability",
                        severity="error",
                        dimensionless_value=pi_omega,
                        admissible_range="[0, 0.5]",
                        message=f"Rod {p.name!r} violates Pi_omega <= 0.5",
                    )
                )

        elif p.part_type == "shell":
            # Eq. 2: D = E * t^3 / (12 * (1 - nu^2)), L_b = (D / (rho_A * g))^(1/3), Pi_b = L_b / L
            if not (-0.99 < p.poisson_ratio < 0.499):
                diags.append(
                    StaticValidationDiagnostic(
                        part_name=p.name,
                        check_id="invalid_poisson_ratio",
                        severity="error",
                        dimensionless_value=p.poisson_ratio,
                        admissible_range="(-0.99, 0.499)",
                        message=f"Shell {p.name!r} has invalid Poisson ratio nu={p.poisson_ratio}",
                    )
                )
                continue
            d_bend = (p.youngs_modulus_pa * (p.thickness_m ** 3)) / (12.0 * (1.0 - p.poisson_ratio ** 2))
            l_b = (d_bend / max(p.areal_density_kg_m2 * gravity_mps2, 1e-12)) ** (1.0 / 3.0)
            pi_b = l_b / max(p.extent_m, 1e-6)
            iters = 128 if pi_b >= 0.3 else 16
            dims = {"pi_b": round(pi_b, 6)}
            if p.unsupported and p.standing_height_m > 0.0:
                pi_c = p.standing_height_m / max(l_b, 1e-9)
                dims["pi_c"] = round(pi_c, 6)
                # Eq. 3: freestanding cloth collapse check
                if pi_c > 10.0:
                    diags.append(
                        StaticValidationDiagnostic(
                            part_name=p.name,
                            check_id="shell_freestanding_collapse",
                            severity="error",
                            dimensionless_value=round(pi_c, 4),
                            admissible_range="[0, 10.0]",
                            message=(
                                f"Unsupported shell {p.name!r} has Pi_c=H_c/L_b={pi_c:.2f} > 10.0; "
                                "increase thickness/stiffness or rest flat to prevent simulation collapse."
                            ),
                        )
                    )
            compiled.append(
                CompiledPartSolverSettings(
                    name=p.name,
                    part_type="shell",
                    bending_length_m=round(l_b, 8),
                    solver_iterations=iters,
                    dimensionless_numbers=dims,
                )
            )

        else:
            compiled.append(
                CompiledPartSolverSettings(
                    name=p.name,
                    part_type=p.part_type,
                    solver_iterations=32 if p.part_type == "volume" else 16,
                )
            )

    for c in couplings or []:
        if c.part_a not in part_map or c.part_b not in part_map:
            diags.append(
                StaticValidationDiagnostic(
                    part_name=f"{c.part_a}->{c.part_b}",
                    check_id="coupling_missing_part",
                    severity="error",
                    dimensionless_value=0.0,
                    admissible_range="both parts declared",
                    message=f"Coupling references undeclared part(s): {c.part_a!r}, {c.part_b!r}",
                )
            )
            continue
        pa, pb = part_map[c.part_a], part_map[c.part_b]
        if c.kind == "sew" and not (pa.part_type == "shell" and pb.part_type == "shell"):
            diags.append(
                StaticValidationDiagnostic(
                    part_name=f"{c.part_a}->{c.part_b}",
                    check_id="invalid_sew_coupling",
                    severity="error",
                    dimensionless_value=0.0,
                    admissible_range="shell <-> shell",
                    message="Sew coupling requires both parts to be typed as 'shell'.",
                )
            )
        if c.kind == "pin_rigid" and c.pin_margin_mm < 4.0:
            diags.append(
                StaticValidationDiagnostic(
                    part_name=f"{c.part_a}->{c.part_b}",
                    check_id="insufficient_pin_margin",
                    severity="warning",
                    dimensionless_value=c.pin_margin_mm,
                    admissible_range="[4.0, inf) mm",
                    message=f"Deformable-to-rigid pin margin {c.pin_margin_mm} mm < 4.0 mm recommended by USDCraft v2.",
                )
            )

    has_error = any(d.severity == "error" for d in diags)
    return USDCraftValidationReport(
        schema="gpai.usdcraft_stability.v1",
        asset_name=asset_name,
        dt_s=dt_s,
        valid=not has_error,
        compiled_parts=compiled,
        diagnostics=diags,
        physical_execution_authorized=False,
    )


__all__ = [
    "CompiledPartSolverSettings",
    "PartCoupling",
    "PhysicsTypedPart",
    "StaticValidationDiagnostic",
    "USDCraftValidationReport",
    "validate_physics_typed_asset",
]
