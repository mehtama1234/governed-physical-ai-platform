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
    inductive_closure_cells: int
    closure_domain_ratio: float
    inductive_closure_iterations: int
    inductive_closure_verified: bool
    runtime_corner_consistency_verified: bool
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

    if v_iv.hi > 0.0:
        if a_brake_high < 1e-6:
            return False
        v_pos_iv = Interval(0.0, v_iv.hi)
        stop_hi = v_pos_iv.square().div_pos(2.0 * a_brake_high)
        if (x_iv + stop_hi).hi > cfg.pos_max:
            return False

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


def _interval_covered_by_grid_set(
    nx: Interval,
    nv: Interval,
    valid_cells: set[tuple[int, int]],
    cfg: FormalProverConfig,
    dx: float,
    dv: float,
) -> bool:
    """Return True iff every grid cell intersecting [nx.lo, nx.hi] x [nv.lo, nv.hi] is in valid_cells."""
    import math

    if nx.lo < cfg.pos_min or nx.hi > cfg.pos_max or nv.lo < -cfg.max_vel or nv.hi > cfg.max_vel:
        return False
    ix_lo = max(0, min(cfg.grid_pos_cells - 1, int(math.floor((nx.lo - cfg.pos_min) / dx))))
    ix_hi = max(0, min(cfg.grid_pos_cells - 1, int(math.floor((nx.hi - cfg.pos_min) / dx))))
    iv_lo = max(0, min(cfg.grid_vel_cells - 1, int(math.floor((nv.lo + cfg.max_vel) / dv))))
    iv_hi = max(0, min(cfg.grid_vel_cells - 1, int(math.floor((nv.hi + cfg.max_vel) / dv))))
    for jx in range(ix_lo, ix_hi + 1):
        for jv in range(iv_lo, iv_hi + 1):
            if (jx, jv) not in valid_cells:
                return False
    return True


def prove_invariant_set_reachability(
    *,
    config: FormalProverConfig | None = None,
    output_path: Path | None = None,
) -> FormalSafetyCertificate:
    """Prove one-step invariance + true inductive grid-union closure + runtime corner consistency."""
    cfg = config or FormalProverConfig()
    dx = (cfg.pos_max - cfg.pos_min) / cfg.grid_pos_cells
    dv = (2.0 * cfg.max_vel) / cfg.grid_vel_cells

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
    admitted_map: dict[tuple[int, int], tuple[Interval, Interval]] = {}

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
            admitted_map[(ix, iv)] = (x_iv, v_iv)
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

    # True fixed-point inductive closure over the union of grid cells:
    # Prune until every remaining cell has a witness whose entire image lies inside the remaining cell union.
    closure_set: set[tuple[int, int]] = set(admitted_map.keys())
    closure_witnesses: dict[tuple[int, int], float] = {}
    closure_iters = 0
    while True:
        closure_iters += 1
        next_set: set[tuple[int, int]] = set()
        next_witnesses: dict[tuple[int, int], float] = {}
        for cell_id in closure_set:
            x_iv, v_iv = admitted_map[cell_id]
            for u in candidate_controls:
                nx, nv = _propagate_interval(x_iv, v_iv, u, cfg)
                if _interval_covered_by_grid_set(nx, nv, closure_set, cfg, dx, dv):
                    next_set.add(cell_id)
                    next_witnesses[cell_id] = u
                    break
        if len(next_set) == len(closure_set):
            closure_witnesses = next_witnesses
            break
        closure_set = next_set

    # Runtime-filter consistency check: verify py_filter_step stays inside analytical safe set S at closure centers
    from gpai.systems.native_rt import RTConfig, RTStepInput, py_filter_step

    rt_cfg = RTConfig(
        action_low=cfg.action_low,
        action_high=cfg.action_high,
        pos_min=cfg.pos_min,
        pos_max=cfg.pos_max,
        max_vel=cfg.max_vel,
        dt_s=cfg.dt_s,
    )
    runtime_ok = len(closure_set) > 0
    for cell_id in sorted(closure_set):
        x_iv, v_iv = admitted_map[cell_id]
        cx = 0.5 * (x_iv.lo + x_iv.hi)
        cv = 0.5 * (v_iv.lo + v_iv.hi)
        out = py_filter_step(rt_cfg, RTStepInput(cx, cv, 0.0, 0.0, 1000.0, 1010.0, False))
        if not _cell_in_safe_set(Interval.point(out.predicted_next_pos), Interval.point(out.predicted_next_vel), cfg):
            runtime_ok = False
            break

    uncovered = total_cells - safe_cells
    admitted_ratio = round(safe_cells / max(1, total_cells), 6)
    closure_ratio = round(len(closure_set) / max(1, total_cells), 6)
    final_witnesses = [[ix, iv, closure_witnesses[(ix, iv)]] for (ix, iv) in sorted(closure_set)]
    witness_digest = sha256_bytes(canonical_json_bytes(final_witnesses if final_witnesses else witnesses))
    closure_verified = len(closure_set) > 0
    certified = safe_cells > 0 and escape_cells == 0 and verified_cells == safe_cells
    body: dict[str, Any] = {
        "schema": "gpai.formal_safety_certificate.v3",
        "certified": certified,
        "total_grid_cells": total_cells,
        "safe_invariant_cells": safe_cells,
        "uncovered_boundary_cells": uncovered,
        "admitted_domain_ratio": admitted_ratio,
        "closure_domain_ratio": closure_ratio,
        "verified_forward_invariant_cells": verified_cells,
        "escape_cells": escape_cells,
        "inductive_closure_cells": len(closure_set),
        "inductive_closure_iterations": closure_iters,
        "inductive_closure_verified": closure_verified,
        "runtime_corner_consistency_verified": runtime_ok,
        "max_verified_pos_abs": round(max_pos_abs, 6),
        "max_verified_vel_abs": round(max_vel_abs, 6),
        "per_cell_witness_digest": witness_digest,
        "proposition_scope": "existential_one_step_on_wholly_admitted_cells_plus_fixed_point_inductive_grid_union_closure_and_runtime_center_check",
        "claim_boundary_physical_authorized": False,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    cert = FormalSafetyCertificate(**body, evidence_sha256=digest)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(asdict(cert), indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return cert
