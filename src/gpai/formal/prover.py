"""Symbolic Interval-Arithmetic Forward-Reachability & Invariance Prover (ADR-009).

Partitions the entire continuous operating envelope (x, v) in [pos_min, pos_max] x
[-max_vel, max_vel] into sound 2D interval cells and mathematically proves that
for every continuous state inside the stopping-distance safe invariant set S,
there exists an admissible control action u in [action_low, action_high] whose
entire sound interval image remains inside S (forward invariance, 0 escape cells).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.interval import Interval


@dataclass(frozen=True)
class FormalProverConfig:
    pos_min: float = -1.5
    pos_max: float = 1.5
    max_vel: float = 2.0
    action_low: float = -2.0
    action_high: float = 2.0
    dt_s: float = 0.05
    damping: float = 0.995
    grid_pos_cells: int = 40
    grid_vel_cells: int = 40


@dataclass(frozen=True)
class FormalSafetyCertificate:
    schema: str
    certified: bool
    total_grid_cells: int
    safe_invariant_cells: int
    uncovered_boundary_cells: int
    admitted_domain_ratio: float
    verified_forward_invariant_cells: int
    escape_cells: int
    max_verified_pos_abs: float
    max_verified_vel_abs: float
    per_cell_witness_digest: str
    proposition_scope: str
    claim_boundary_physical_authorized: bool
    evidence_sha256: str


def _cell_in_safe_set(x_iv: Interval, v_iv: Interval, cfg: FormalProverConfig) -> bool:
    """Sound sufficient check: ENTIRE continuous cell X x V lies inside safe set S.

    Uses outward-rounded Interval operations for all intermediate stopping-distance terms
    and direction-specific braking authority (`-action_low` for v > 0, `action_high` for v < 0).
    """
    pos_box = Interval(cfg.pos_min, cfg.pos_max)
    vel_box = Interval(-cfg.max_vel, cfg.max_vel)
    if not (x_iv.subset_of(pos_box) and v_iv.subset_of(vel_box)):
        return False

    a_brake_high = -cfg.action_low if cfg.action_low < 0.0 else 0.0
    a_brake_low = cfg.action_high if cfg.action_high > 0.0 else 0.0

    # Worst-case positive stopping bound: x_hi + v_pos^2 / (2 * a_brake_high) <= pos_max
    if v_iv.hi > 0.0:
        if a_brake_high < 1e-6:
            return False
        v_pos_iv = Interval(0.0, v_iv.hi)
        stop_hi = v_pos_iv.square().div_pos(2.0 * a_brake_high)
        if (x_iv + stop_hi).hi > cfg.pos_max:
            return False

    # Worst-case negative stopping bound: x_lo - v_neg^2 / (2 * a_brake_low) >= pos_min
    if v_iv.lo < 0.0:
        if a_brake_low < 1e-6:
            return False
        v_neg_iv = Interval(v_iv.lo, 0.0)
        stop_lo = v_neg_iv.square().div_pos(2.0 * a_brake_low)
        if (x_iv - stop_lo).lo < cfg.pos_min:
            return False

    return True


def _propagate_interval(
    x_iv: Interval,
    v_iv: Interval,
    u: float,
    cfg: FormalProverConfig,
) -> tuple[Interval, Interval]:
    """Sound outward-rounded interval enclosure of next state (X', V') under constant control u."""
    dt_sq = Interval.point(cfg.dt_s).square()
    u_pos = dt_sq.scale(0.5).scale(u)
    u_vel = Interval.point(cfg.dt_s).scale(u)
    next_x = x_iv + v_iv.scale(cfg.dt_s) + u_pos
    next_v = v_iv.scale(cfg.damping) + u_vel
    return next_x, next_v


def prove_invariant_set_reachability(
    *,
    config: FormalProverConfig | None = None,
    output_path: Path | None = None,
) -> FormalSafetyCertificate:
    """Prove existential one-step invariance over all wholly-admitted continuous interval cells inside S."""
    cfg = config or FormalProverConfig()
    dx = (cfg.pos_max - cfg.pos_min) / cfg.grid_pos_cells
    dv = (2.0 * cfg.max_vel) / cfg.grid_vel_cells

    # Candidate admissible safe controls (braking + zero + gentle corrective)
    candidate_controls = (
        cfg.action_low,
        0.5 * cfg.action_low,
        0.0,
        0.5 * cfg.action_high,
        cfg.action_high,
    )

    total_cells = cfg.grid_pos_cells * cfg.grid_vel_cells
    safe_cells = 0
    verified_cells = 0
    escape_cells = 0
    max_pos_abs = 0.0
    max_vel_abs = 0.0
    witnesses: list[list[Any]] = []

    for ix in range(cfg.grid_pos_cells):
        x_lo = cfg.pos_min + ix * dx
        x_hi = x_lo + dx
        x_iv = Interval(x_lo, x_hi)
        for iv in range(cfg.grid_vel_cells):
            v_lo = -cfg.max_vel + iv * dv
            v_hi = v_lo + dv
            v_iv = Interval(v_lo, v_hi)

            if not _cell_in_safe_set(x_iv, v_iv, cfg):
                continue

            safe_cells += 1
            # Prove existence of at least one admissible control u keeping the ENTIRE interval inside S
            proven_safe = False
            witness_u: float | None = None
            for u in candidate_controls:
                nx, nv = _propagate_interval(x_iv, v_iv, u, cfg)
                if _cell_in_safe_set(nx, nv, cfg):
                    proven_safe = True
                    witness_u = u
                    max_pos_abs = max(max_pos_abs, abs(nx.lo), abs(nx.hi))
                    max_vel_abs = max(max_vel_abs, abs(nv.lo), abs(nv.hi))
                    break

            if proven_safe:
                verified_cells += 1
                witnesses.append([ix, iv, witness_u])
            else:
                escape_cells += 1

    uncovered = total_cells - safe_cells
    admitted_ratio = round(safe_cells / max(1, total_cells), 6)
    witness_digest = sha256_bytes(canonical_json_bytes(witnesses))
    certified = safe_cells > 0 and escape_cells == 0 and verified_cells == safe_cells
    body: dict[str, Any] = {
        "schema": "gpai.formal_safety_certificate.v2",
        "certified": certified,
        "total_grid_cells": total_cells,
        "safe_invariant_cells": safe_cells,
        "uncovered_boundary_cells": uncovered,
        "admitted_domain_ratio": admitted_ratio,
        "verified_forward_invariant_cells": verified_cells,
        "escape_cells": escape_cells,
        "max_verified_pos_abs": round(max_pos_abs, 6),
        "max_verified_vel_abs": round(max_vel_abs, 6),
        "per_cell_witness_digest": witness_digest,
        "proposition_scope": "existential_one_step_constant_witness_on_wholly_admitted_cells_not_runtime_policy_closure",
        "claim_boundary_physical_authorized": False,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    cert = FormalSafetyCertificate(**body, evidence_sha256=digest)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(asdict(cert), indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return cert
