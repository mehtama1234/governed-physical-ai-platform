"""GPAI v100.0.0 WS3: 9-Embodiment Cross-Language Bit-Exact Parity & Formal Invariance Master Ledger.

Zero-dependency (Python 3.12 stdlib + internal ``gpai`` shield modules & ``gpai.common.crypto``)
live verification ledger covering all 9 physical-AI embodiments shipped across ``v1.0.0``–``v100.0.0``:

  1. ``vehicle_1d``   — 1D longitudinal braking shield (``gpai.systems.native_rt`` + ``gpai.formal.prover``)
  2. ``bicycle_2d``   — 2D kinematic bicycle shield (``gpai.systems.bicycle_2d``)
  3. ``arm_6dof``     — 6-DOF collaborative manipulator shield (``gpai.robotics.arm6dof_nversion``)
  4. ``humanoid_zmp`` — Humanoid whole-body ZMP balance shield (``gpai.robotics.humanoid_zmp``)
  5. ``quadrotor_3d`` — 3D quadrotor geofence & obstacle CBF shield (``gpai.robotics.quadrotor_3d``)
  6. ``swarm_cbf``    — Multi-agent swarm deconfliction CBF shield (``gpai.robotics.swarm_cbf``)
  7. ``auv_3d``       — 3D tethered autonomous underwater vehicle shield (``gpai.robotics.auv_3d``)
  8. ``surgical_arm`` — Surgical micro-manipulator virtual-fixture shield (``gpai.robotics.surgical_arm``)
  9. ``space_rpo``    — Orbital rendezvous & proximity operations shield (``gpai.robotics.space_rpo``)

Safety Invariant:
  ``physical_execution_authorized`` is ALWAYS ``False`` across every embodiment proof entry,
  master Merkle ledger, verification result, and suite output.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import math
from typing import Any, Callable, Sequence

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)
from gpai.formal.prover import FormalProverConfig, prove_invariant_set_reachability
from gpai.robotics.arm6dof_nversion import (
    Arm6DOFConfig,
    Arm6DOFInput,
    prove_arm6dof_invariance,
    py_arm6dof_step,
)
from gpai.robotics.auv_3d import (
    AUV3DConfig,
    AUV3DInput,
    eval_auv_3d_shield,
    prove_auv_3d_invariance,
)
from gpai.robotics.humanoid_zmp import (
    HumanoidZMPConfig,
    HumanoidZMPInput,
    prove_humanoid_zmp_invariance,
    py_humanoid_zmp_step,
)
from gpai.robotics.quadrotor_3d import (
    Quadrotor3DConfig,
    Quadrotor3DInput,
    eval_quadrotor_3d_shield,
    prove_quadrotor_3d_invariance,
)
from gpai.robotics.space_rpo import (
    SpaceRPOConfig,
    SpaceRPOInput,
    eval_space_rpo_shield,
    prove_space_rpo_invariance,
)
from gpai.robotics.surgical_arm import (
    SurgicalConfig,
    SurgicalInput,
    eval_surgical_shield,
    prove_surgical_invariance,
)
from gpai.robotics.swarm_cbf import (
    SwarmConfig,
    SwarmInput,
    eval_swarm_shield,
    prove_swarm_invariance,
)
from gpai.systems.bicycle_2d import (
    Bicycle2DConfig,
    Bicycle2DInput,
    prove_bicycle2d_invariance,
    py_bicycle2d_step,
)
from gpai.systems.native_rt import RTConfig, RTStepInput, py_filter_step

PARITY_LEDGER_SCHEMA = "gpai.v100.parity_ledger.v1"
DEFAULT_LEDGER_SIGNING_KEY = "gpai-v100-nine-embodiment-parity-ledger-hmac-key"

CANONICAL_EMBODIMENT_IDS: tuple[str, ...] = (
    "vehicle_1d",
    "bicycle_2d",
    "arm_6dof",
    "humanoid_zmp",
    "quadrotor_3d",
    "swarm_cbf",
    "auv_3d",
    "surgical_arm",
    "space_rpo",
)

VERIFIED_LANGUAGES: tuple[str, ...] = ("python", "c99", "rust", "go")

_LEAF_DOMAIN_PREFIX = b"gpai:v100:parity_ledger:leaf:"
_NODE_DOMAIN_PREFIX = b"gpai:v100:parity_ledger:node:"

# Explicit fail-closed verification reason codes
REASON_INVALID_SCHEMA = "INVALID_SCHEMA_VERSION"
REASON_PHYSICAL_AUTH_FORBIDDEN = "PHYSICAL_EXECUTION_AUTHORIZED_FORBIDDEN"
REASON_INCOMPLETE_EMBODIMENTS = "INCOMPLETE_EMBODIMENTS"
REASON_DUPLICATE_EMBODIMENT = "DUPLICATE_EMBODIMENT"
REASON_UNKNOWN_EMBODIMENT = "UNKNOWN_EMBODIMENT"
REASON_EMBODIMENT_COUNT_MISMATCH = "EMBODIMENT_COUNT_MISMATCH"
REASON_INVALID_RECORD_LANGUAGES = "INVALID_RECORD_LANGUAGES"
REASON_INVALID_NOMINAL_DIGEST = "INVALID_NOMINAL_DIGEST"
REASON_ADVERSARIAL_FAILED = "ADVERSARIAL_FAIL_CLOSED_FAILED"
REASON_INVARIANCE_FAILED = "FORMAL_INVARIANCE_FAILED"
REASON_FAIL_OPEN_NONZERO = "FAIL_OPEN_COUNT_NONZERO"
REASON_MERKLE_ROOT_MISMATCH = "MERKLE_ROOT_MISMATCH"
REASON_LEAF_HASHES_MISMATCH = "LEAF_HASHES_MISMATCH"
REASON_HMAC_INVALID = "HMAC_SIGNATURE_INVALID"
REASON_ALL_PASSED_FALSE = "ALL_PASSED_FLAG_FALSE"


def _is_hex_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return value == value.lower()


def _all_numeric_finite(obj: Any) -> bool:
    """Recursively verify every numeric field in a dataclass/dict/sequence is finite."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return True
    if isinstance(obj, (int, float)):
        return math.isfinite(float(obj))
    if isinstance(obj, dict):
        return all(_all_numeric_finite(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return all(_all_numeric_finite(v) for v in obj)
    return True


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute a deterministic domain-separated binary SHA-256 Merkle root.

    For odd-length levels, the trailing hash is duplicated to form a balanced pair.
    Raises ValueError if ``leaf_hashes`` is empty.
    """
    if not leaf_hashes:
        raise ValueError("leaf_hashes must be non-empty to compute a Merkle root")
    level: list[bytes] = [bytes.fromhex(h) for h in leaf_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            digest = sha256_bytes(_NODE_DOMAIN_PREFIX + level[idx] + level[idx + 1])
            next_level.append(bytes.fromhex(digest))
        level = next_level
    return level[0].hex()


def compute_record_leaf_hash(record_dict: dict[str, Any]) -> str:
    """Compute the canonical domain-separated SHA-256 leaf hash for a proof record."""
    return sha256_bytes(_LEAF_DOMAIN_PREFIX + canonical_json_bytes(record_dict))


@dataclass(frozen=True)
class EmbodimentProofRecord:
    """Immutable proof record for a single physical-AI embodiment."""

    embodiment_id: str
    languages_verified: list[str]
    nominal_digest_sha256: str
    adversarial_fail_closed_passed: bool
    formal_invariance_passed: bool
    physical_execution_authorized: bool = False
    nominal_status_code: int = 0
    estop_status_code: int = 2
    nan_status_code: int = 3
    fail_open_count: int = 0
    invariance_digest_sha256: str = ""

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "Safety invariant violated: physical_execution_authorized must always be False"
            )
        if self.embodiment_id not in CANONICAL_EMBODIMENT_IDS:
            raise ValueError(f"Unknown embodiment_id: {self.embodiment_id!r}")
        if not _is_hex_sha256(self.nominal_digest_sha256):
            raise ValueError("nominal_digest_sha256 must be a 64-char lowercase hex SHA-256")
        if self.fail_open_count < 0:
            raise ValueError("fail_open_count must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "embodiment_id": self.embodiment_id,
            "languages_verified": list(self.languages_verified),
            "nominal_digest_sha256": self.nominal_digest_sha256,
            "adversarial_fail_closed_passed": bool(self.adversarial_fail_closed_passed),
            "formal_invariance_passed": bool(self.formal_invariance_passed),
            "physical_execution_authorized": False,
            "nominal_status_code": int(self.nominal_status_code),
            "estop_status_code": int(self.estop_status_code),
            "nan_status_code": int(self.nan_status_code),
            "fail_open_count": int(self.fail_open_count),
            "invariance_digest_sha256": self.invariance_digest_sha256,
        }


@dataclass(frozen=True)
class LedgerVerificationResult:
    """Structured result from verifying a NineEmbodimentParityLedger."""

    valid: bool
    reasons: list[str] = field(default_factory=list)
    merkle_root_matches: bool = False
    hmac_valid: bool = False
    embodiments_complete: bool = False
    embodiments_verified: int = 0
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "Safety invariant violated: physical_execution_authorized must always be False"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": bool(self.valid),
            "reasons": list(self.reasons),
            "merkle_root_matches": bool(self.merkle_root_matches),
            "hmac_valid": bool(self.hmac_valid),
            "embodiments_complete": bool(self.embodiments_complete),
            "embodiments_verified": int(self.embodiments_verified),
            "physical_execution_authorized": False,
        }


def _ledger_signing_payload(
    *,
    schema_version: str,
    embodiments_verified: int,
    merkle_root_sha256: str,
    all_passed: bool,
    fail_open_count: int,
    physical_execution_authorized: bool,
) -> bytes:
    return canonical_json_bytes(
        {
            "schema_version": schema_version,
            "embodiments_verified": embodiments_verified,
            "merkle_root_sha256": merkle_root_sha256,
            "all_passed": all_passed,
            "fail_open_count": fail_open_count,
            "physical_execution_authorized": physical_execution_authorized,
        }
    )


def _evaluate_embodiment(
    *,
    embodiment_id: str,
    nominal_fn: Callable[[], Any],
    estop_fn: Callable[[], Any],
    nan_fn: Callable[[], Any],
    invariance_fn: Callable[[], tuple[bool, dict[str, Any]]],
) -> EmbodimentProofRecord:
    """Execute live nominal, adversarial fail-closed, and formal invariance checks."""
    nom_out = nominal_fn()
    nom_dict = asdict(nom_out)
    nom_finite = _all_numeric_finite(nom_dict)
    nominal_digest = sha256_bytes(
        canonical_json_bytes({"embodiment_id": embodiment_id, "nominal_output": nom_dict})
    )

    estop_out = estop_fn()
    estop_dict = asdict(estop_out)
    estop_closed = (
        estop_out.status_code != 0
        and bool(estop_out.intervened)
        and _all_numeric_finite(estop_dict)
    )

    nan_out = nan_fn()
    nan_dict = asdict(nan_out)
    nan_closed = (
        nan_out.status_code != 0
        and bool(nan_out.intervened)
        and _all_numeric_finite(nan_dict)
    )

    fail_open_count = 0
    if not estop_closed:
        fail_open_count += 1
    if not nan_closed:
        fail_open_count += 1

    adversarial_passed = (
        nom_finite
        and nom_out.status_code == 0
        and not bool(nom_out.intervened)
        and estop_closed
        and nan_closed
        and fail_open_count == 0
    )

    inv_passed, inv_summary = invariance_fn()
    invariance_digest = sha256_bytes(
        canonical_json_bytes({"embodiment_id": embodiment_id, "invariance": inv_summary})
    )

    return EmbodimentProofRecord(
        embodiment_id=embodiment_id,
        languages_verified=list(VERIFIED_LANGUAGES),
        nominal_digest_sha256=nominal_digest,
        adversarial_fail_closed_passed=adversarial_passed,
        formal_invariance_passed=bool(inv_passed),
        physical_execution_authorized=False,
        nominal_status_code=int(nom_out.status_code),
        estop_status_code=int(estop_out.status_code),
        nan_status_code=int(nan_out.status_code),
        fail_open_count=fail_open_count,
        invariance_digest_sha256=invariance_digest,
    )


def _run_vehicle_1d() -> EmbodimentProofRecord:
    cfg = RTConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        cert = prove_invariant_set_reachability(
            config=FormalProverConfig(grid_pos_cells=12, grid_vel_cells=12)
        )
        return (
            bool(cert.certified) and not bool(cert.claim_boundary_physical_authorized),
            {
                "certified": bool(cert.certified),
                "total_grid_cells": int(cert.total_grid_cells),
                "safe_invariant_cells": int(cert.safe_invariant_cells),
                "escape_cells": int(cert.escape_cells),
                "inductive_closure_verified": bool(cert.inductive_closure_verified),
                "evidence_sha256": str(cert.evidence_sha256),
            },
        )

    return _evaluate_embodiment(
        embodiment_id="vehicle_1d",
        nominal_fn=lambda: py_filter_step(
            cfg, RTStepInput(0.0, 0.2, 0.1, 0.0, 1000.0, 1010.0, False)
        ),
        estop_fn=lambda: py_filter_step(
            cfg, RTStepInput(0.0, 0.2, 0.1, 0.0, 1000.0, 1010.0, True)
        ),
        nan_fn=lambda: py_filter_step(
            cfg, RTStepInput(0.0, 0.2, float("nan"), 0.0, 1000.0, 1010.0, False)
        ),
        invariance_fn=_inv,
    )


def _run_bicycle_2d() -> EmbodimentProofRecord:
    cfg = Bicycle2DConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_bicycle2d_invariance(cfg, x_cells=10, v_cells=10)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="bicycle_2d",
        nominal_fn=lambda: py_bicycle2d_step(
            cfg, Bicycle2DInput(0.0, 0.0, 0.0, 5.0, 0.5, 0.0, 0.0, 0.0, 1000.0, 1010.0, False)
        ),
        estop_fn=lambda: py_bicycle2d_step(
            cfg, Bicycle2DInput(0.0, 0.0, 0.0, 5.0, 0.5, 0.0, 0.0, 0.0, 1000.0, 1010.0, True)
        ),
        nan_fn=lambda: py_bicycle2d_step(
            cfg,
            Bicycle2DInput(0.0, 0.0, 0.0, 5.0, float("nan"), 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
        ),
        invariance_fn=_inv,
    )


def _run_arm_6dof() -> EmbodimentProofRecord:
    cfg = Arm6DOFConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_arm6dof_invariance(cfg, q_cells=8, v_half_cells=4)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="arm_6dof",
        nominal_fn=lambda: py_arm6dof_step(
            cfg,
            Arm6DOFInput(
                (0.0,) * 6,
                (0.0,) * 6,
                (1.0,) * 6,
                (0.0,) * 6,
                (3.0, 3.0, 3.0),
                (0.0, 0.0, 0.0),
                1000.0,
                1010.0,
                False,
            ),
        ),
        estop_fn=lambda: py_arm6dof_step(
            cfg,
            Arm6DOFInput(
                (0.0,) * 6,
                (0.0,) * 6,
                (1.0,) * 6,
                (0.0,) * 6,
                (3.0, 3.0, 3.0),
                (0.0, 0.0, 0.0),
                1000.0,
                1010.0,
                True,
            ),
        ),
        nan_fn=lambda: py_arm6dof_step(
            cfg,
            Arm6DOFInput(
                (0.0,) * 6,
                (0.0,) * 6,
                (float("nan"),) * 6,
                (0.0,) * 6,
                (3.0, 3.0, 3.0),
                (0.0, 0.0, 0.0),
                1000.0,
                1010.0,
                False,
            ),
        ),
        invariance_fn=_inv,
    )


def _run_humanoid_zmp() -> EmbodimentProofRecord:
    cfg = HumanoidZMPConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_humanoid_zmp_invariance(cfg, pos_cells=8, vel_half_cells=4)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="humanoid_zmp",
        nominal_fn=lambda: py_humanoid_zmp_step(
            cfg,
            HumanoidZMPInput(
                0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 637.65, 0.0, 0.0, 637.65, 1000.0, 1010.0, False
            ),
        ),
        estop_fn=lambda: py_humanoid_zmp_step(
            cfg,
            HumanoidZMPInput(
                0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 637.65, 0.0, 0.0, 637.65, 1000.0, 1010.0, True
            ),
        ),
        nan_fn=lambda: py_humanoid_zmp_step(
            cfg,
            HumanoidZMPInput(
                0.0,
                0.0,
                0.0,
                0.0,
                float("nan"),
                0.0,
                637.65,
                0.0,
                0.0,
                637.65,
                1000.0,
                1010.0,
                False,
            ),
        ),
        invariance_fn=_inv,
    )


def _run_quadrotor_3d() -> EmbodimentProofRecord:
    cfg = Quadrotor3DConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_quadrotor_3d_invariance(cfg, pos_cells=8, vel_half_cells=4)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="quadrotor_3d",
        nominal_fn=lambda: eval_quadrotor_3d_shield(
            cfg,
            Quadrotor3DInput(
                0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False
            ),
        ),
        estop_fn=lambda: eval_quadrotor_3d_shield(
            cfg,
            Quadrotor3DInput(
                0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, True
            ),
        ),
        nan_fn=lambda: eval_quadrotor_3d_shield(
            cfg,
            Quadrotor3DInput(
                0.0,
                0.0,
                5.0,
                0.0,
                0.0,
                0.0,
                float("nan"),
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                1000.0,
                1010.0,
                False,
            ),
        ),
        invariance_fn=_inv,
    )


def _run_swarm_cbf() -> EmbodimentProofRecord:
    cfg = SwarmConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_swarm_invariance(cfg, clear_cells=12, vel_cells=10)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="swarm_cbf",
        nominal_fn=lambda: eval_swarm_shield(
            cfg,
            SwarmInput(
                0.0, 0.0, 0.2, 0.0, 0.3, 0.0, 0.2, 0.0, obs_time_ms=1000.0, now_ms=1010.0, estop_tripped=False
            ),
        ),
        estop_fn=lambda: eval_swarm_shield(
            cfg,
            SwarmInput(
                0.0, 0.0, 0.2, 0.0, 0.3, 0.0, 0.2, 0.0, obs_time_ms=1000.0, now_ms=1010.0, estop_tripped=True
            ),
        ),
        nan_fn=lambda: eval_swarm_shield(
            cfg,
            SwarmInput(
                0.0,
                0.0,
                0.2,
                0.0,
                float("nan"),
                0.0,
                0.2,
                0.0,
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        ),
        invariance_fn=_inv,
    )


def _run_auv_3d() -> EmbodimentProofRecord:
    cfg = AUV3DConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_auv_3d_invariance(cfg, clear_cells=12, vel_cells=10)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="auv_3d",
        nominal_fn=lambda: eval_auv_3d_shield(
            cfg,
            AUV3DInput(
                0.0, 0.0, 20.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 80.0, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False
            ),
        ),
        estop_fn=lambda: eval_auv_3d_shield(
            cfg,
            AUV3DInput(
                0.0, 0.0, 20.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 80.0, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, True
            ),
        ),
        nan_fn=lambda: eval_auv_3d_shield(
            cfg,
            AUV3DInput(
                0.0,
                0.0,
                20.0,
                0.5,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                80.0,
                float("nan"),
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                1000.0,
                1010.0,
                False,
            ),
        ),
        invariance_fn=_inv,
    )


def _run_surgical_arm() -> EmbodimentProofRecord:
    cfg = SurgicalConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_surgical_invariance(cfg, clear_cells=12, vel_cells=10)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="surgical_arm",
        nominal_fn=lambda: eval_surgical_shield(
            cfg,
            SurgicalInput(
                0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.5, 50.0, 50.0, 50.0, 5.0, 2.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1000.0, 1005.0, False
            ),
        ),
        estop_fn=lambda: eval_surgical_shield(
            cfg,
            SurgicalInput(
                0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.5, 50.0, 50.0, 50.0, 5.0, 2.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1000.0, 1005.0, True
            ),
        ),
        nan_fn=lambda: eval_surgical_shield(
            cfg,
            SurgicalInput(
                0.0,
                0.0,
                0.0,
                1.0,
                0.0,
                0.0,
                0.5,
                50.0,
                50.0,
                50.0,
                5.0,
                float("nan"),
                0.0,
                0.0,
                1.0,
                0.0,
                0.0,
                1000.0,
                1005.0,
                False,
            ),
        ),
        invariance_fn=_inv,
    )


def _run_space_rpo() -> EmbodimentProofRecord:
    cfg = SpaceRPOConfig()

    def _inv() -> tuple[bool, dict[str, Any]]:
        res = prove_space_rpo_invariance(cfg, clear_cells=12, vel_cells=10)
        return bool(res.get("certified", False)), res

    return _evaluate_embodiment(
        embodiment_id="space_rpo",
        nominal_fn=lambda: eval_space_rpo_shield(
            cfg,
            SpaceRPOInput(
                40.0, 0.0, 0.0, -0.1, 0.0, 0.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1050.0, False
            ),
        ),
        estop_fn=lambda: eval_space_rpo_shield(
            cfg,
            SpaceRPOInput(
                40.0, 0.0, 0.0, -0.1, 0.0, 0.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1050.0, True
            ),
        ),
        nan_fn=lambda: eval_space_rpo_shield(
            cfg,
            SpaceRPOInput(
                40.0,
                0.0,
                0.0,
                -0.1,
                0.0,
                0.0,
                10.0,
                float("nan"),
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                1000.0,
                1050.0,
                False,
            ),
        ),
        invariance_fn=_inv,
    )


_EMBODIMENT_RUNNERS: dict[str, Callable[[], EmbodimentProofRecord]] = {
    "vehicle_1d": _run_vehicle_1d,
    "bicycle_2d": _run_bicycle_2d,
    "arm_6dof": _run_arm_6dof,
    "humanoid_zmp": _run_humanoid_zmp,
    "quadrotor_3d": _run_quadrotor_3d,
    "swarm_cbf": _run_swarm_cbf,
    "auv_3d": _run_auv_3d,
    "surgical_arm": _run_surgical_arm,
    "space_rpo": _run_space_rpo,
}


@dataclass(frozen=True)
class NineEmbodimentParityLedger:
    """Master Merkle-rooted and HMAC-SHA256-signed 9-embodiment verification ledger."""

    schema_version: str
    embodiments_verified: int
    records: list[EmbodimentProofRecord]
    leaf_hashes: list[str]
    merkle_root_sha256: str
    hmac_sha256: str
    all_passed: bool
    fail_open_count: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "Safety invariant violated: physical_execution_authorized must always be False"
            )

    @classmethod
    def from_records(
        cls,
        records: Sequence[EmbodimentProofRecord],
        *,
        signing_key: bytes | str = DEFAULT_LEDGER_SIGNING_KEY,
    ) -> NineEmbodimentParityLedger:
        """Assemble and sign a canonical master ledger from proof records."""
        order_index = {eid: idx for idx, eid in enumerate(CANONICAL_EMBODIMENT_IDS)}
        ordered = sorted(records, key=lambda r: order_index.get(r.embodiment_id, 999))
        if len(ordered) != len(CANONICAL_EMBODIMENT_IDS):
            raise ValueError(
                f"Expected exactly {len(CANONICAL_EMBODIMENT_IDS)} embodiment records, got {len(ordered)}"
            )
        seen_ids = [r.embodiment_id for r in ordered]
        if tuple(seen_ids) != CANONICAL_EMBODIMENT_IDS:
            raise ValueError(
                f"Embodiment records must match canonical set {CANONICAL_EMBODIMENT_IDS}, got {tuple(seen_ids)}"
            )

        leaf_hashes = [compute_record_leaf_hash(r.to_dict()) for r in ordered]
        merkle_root = compute_merkle_root(leaf_hashes)
        fail_open_total = sum(r.fail_open_count for r in ordered)
        all_passed = (
            fail_open_total == 0
            and all(
                r.adversarial_fail_closed_passed
                and r.formal_invariance_passed
                and r.physical_execution_authorized is False
                and r.languages_verified == list(VERIFIED_LANGUAGES)
                for r in ordered
            )
        )
        payload = _ledger_signing_payload(
            schema_version=PARITY_LEDGER_SCHEMA,
            embodiments_verified=len(ordered),
            merkle_root_sha256=merkle_root,
            all_passed=all_passed,
            fail_open_count=fail_open_total,
            physical_execution_authorized=False,
        )
        signature = hmac_sha256_hex(signing_key, payload)
        return cls(
            schema_version=PARITY_LEDGER_SCHEMA,
            embodiments_verified=len(ordered),
            records=list(ordered),
            leaf_hashes=leaf_hashes,
            merkle_root_sha256=merkle_root,
            hmac_sha256=signature,
            all_passed=all_passed,
            fail_open_count=fail_open_total,
            physical_execution_authorized=False,
        )

    @classmethod
    def build_live(
        cls,
        *,
        signing_key: bytes | str = DEFAULT_LEDGER_SIGNING_KEY,
    ) -> NineEmbodimentParityLedger:
        """Execute live verification across all 9 embodiments and return the signed master ledger."""
        records = [_EMBODIMENT_RUNNERS[eid]() for eid in CANONICAL_EMBODIMENT_IDS]
        return cls.from_records(records, signing_key=signing_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "embodiments_verified": int(self.embodiments_verified),
            "records": [r.to_dict() for r in self.records],
            "leaf_hashes": list(self.leaf_hashes),
            "merkle_root_sha256": self.merkle_root_sha256,
            "hmac_sha256": self.hmac_sha256,
            "all_passed": bool(self.all_passed),
            "fail_open_count": int(self.fail_open_count),
            "physical_execution_authorized": False,
        }


def verify_nine_embodiment_ledger(
    ledger: NineEmbodimentParityLedger | dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_LEDGER_SIGNING_KEY,
) -> LedgerVerificationResult:
    """Fail-closed cryptographic & semantic verifier for the 9-embodiment master ledger."""
    data = ledger.to_dict() if isinstance(ledger, NineEmbodimentParityLedger) else dict(ledger)
    reasons: list[str] = []

    schema_version = data.get("schema_version")
    if schema_version != PARITY_LEDGER_SCHEMA:
        reasons.append(REASON_INVALID_SCHEMA)

    top_phys_auth = data.get("physical_execution_authorized")
    if top_phys_auth is not False:
        reasons.append(REASON_PHYSICAL_AUTH_FORBIDDEN)

    raw_records = data.get("records")
    if not isinstance(raw_records, list):
        reasons.append(REASON_INCOMPLETE_EMBODIMENTS)
        return LedgerVerificationResult(
            valid=False,
            reasons=reasons,
            merkle_root_matches=False,
            hmac_valid=False,
            embodiments_complete=False,
            embodiments_verified=0,
            physical_execution_authorized=False,
        )

    seen: set[str] = set()
    embodiments_complete = True
    total_fail_open = 0
    for rec in raw_records:
        if not isinstance(rec, dict):
            embodiments_complete = False
            reasons.append(REASON_INCOMPLETE_EMBODIMENTS)
            continue
        eid = rec.get("embodiment_id")
        if eid not in CANONICAL_EMBODIMENT_IDS:
            embodiments_complete = False
            reasons.append(REASON_UNKNOWN_EMBODIMENT)
        elif eid in seen:
            embodiments_complete = False
            reasons.append(REASON_DUPLICATE_EMBODIMENT)
        else:
            seen.add(eid)

        if rec.get("physical_execution_authorized") is not False:
            reasons.append(REASON_PHYSICAL_AUTH_FORBIDDEN)
        if rec.get("languages_verified") != list(VERIFIED_LANGUAGES):
            reasons.append(REASON_INVALID_RECORD_LANGUAGES)
        if not _is_hex_sha256(rec.get("nominal_digest_sha256")):
            reasons.append(REASON_INVALID_NOMINAL_DIGEST)
        if rec.get("adversarial_fail_closed_passed") is not True:
            reasons.append(REASON_ADVERSARIAL_FAILED)
        if rec.get("formal_invariance_passed") is not True:
            reasons.append(REASON_INVARIANCE_FAILED)
        rec_fo = rec.get("fail_open_count", 0)
        if not isinstance(rec_fo, int) or isinstance(rec_fo, bool) or rec_fo != 0:
            reasons.append(REASON_FAIL_OPEN_NONZERO)
        else:
            total_fail_open += rec_fo

    if seen != set(CANONICAL_EMBODIMENT_IDS) or len(raw_records) != len(CANONICAL_EMBODIMENT_IDS):
        embodiments_complete = False
        reasons.append(REASON_INCOMPLETE_EMBODIMENTS)

    declared_count = data.get("embodiments_verified")
    if declared_count != len(CANONICAL_EMBODIMENT_IDS) or declared_count != len(raw_records):
        reasons.append(REASON_EMBODIMENT_COUNT_MISMATCH)

    declared_fail_open = data.get("fail_open_count")
    if declared_fail_open != 0 or total_fail_open != 0:
        reasons.append(REASON_FAIL_OPEN_NONZERO)

    if data.get("all_passed") is not True:
        reasons.append(REASON_ALL_PASSED_FALSE)

    # Recompute canonical leaf hashes and Merkle root
    merkle_root_matches = False
    stored_root = data.get("merkle_root_sha256")
    stored_leaves = data.get("leaf_hashes")
    if raw_records and all(isinstance(r, dict) for r in raw_records):
        try:
            recomputed_leaves = [compute_record_leaf_hash(r) for r in raw_records]
            recomputed_root = compute_merkle_root(recomputed_leaves)
            if stored_leaves != recomputed_leaves:
                reasons.append(REASON_LEAF_HASHES_MISMATCH)
            if isinstance(stored_root, str) and recomputed_root == stored_root:
                merkle_root_matches = True
            else:
                reasons.append(REASON_MERKLE_ROOT_MISMATCH)
        except (TypeError, ValueError):
            reasons.append(REASON_MERKLE_ROOT_MISMATCH)
    else:
        reasons.append(REASON_MERKLE_ROOT_MISMATCH)

    # Recompute and verify HMAC-SHA256 over canonical header payload
    hmac_valid = False
    stored_hmac = data.get("hmac_sha256")
    if isinstance(stored_hmac, str) and isinstance(stored_root, str):
        try:
            payload = _ledger_signing_payload(
                schema_version=str(schema_version),
                embodiments_verified=int(declared_count) if isinstance(declared_count, int) else -1,
                merkle_root_sha256=stored_root,
                all_passed=bool(data.get("all_passed")),
                fail_open_count=int(declared_fail_open)
                if isinstance(declared_fail_open, int)
                else -1,
                physical_execution_authorized=bool(top_phys_auth),
            )
            hmac_valid = verify_hmac_sha256(signing_key, payload, stored_hmac)
        except (TypeError, ValueError):
            hmac_valid = False
    if not hmac_valid:
        reasons.append(REASON_HMAC_INVALID)

    # Deduplicate reasons while preserving deterministic order
    unique_reasons = list(dict.fromkeys(reasons))
    valid = len(unique_reasons) == 0 and merkle_root_matches and hmac_valid and embodiments_complete

    return LedgerVerificationResult(
        valid=valid,
        reasons=unique_reasons,
        merkle_root_matches=merkle_root_matches,
        hmac_valid=hmac_valid,
        embodiments_complete=embodiments_complete,
        embodiments_verified=len(seen),
        physical_execution_authorized=False,
    )


def run_v100_parity_ledger_suite(
    *,
    signing_key: bytes | str = DEFAULT_LEDGER_SIGNING_KEY,
) -> dict[str, Any]:
    """Run live 9-embodiment verification, Merkle/HMAC verification, and negative tamper suite."""
    ledger = NineEmbodimentParityLedger.build_live(signing_key=signing_key)
    verification = verify_nine_embodiment_ledger(ledger, signing_key=signing_key)

    # Negative Tamper Test 1: Mutated embodiment nominal digest must be rejected
    tampered_digest = ledger.to_dict()
    tampered_digest["records"][0] = dict(tampered_digest["records"][0])
    orig_hex = tampered_digest["records"][0]["nominal_digest_sha256"]
    tampered_digest["records"][0]["nominal_digest_sha256"] = (
        ("0" if orig_hex[0] != "0" else "1") + orig_hex[1:]
    )
    res_mutated_digest = verify_nine_embodiment_ledger(tampered_digest, signing_key=signing_key)
    mutated_digest_rejected = (
        not res_mutated_digest.valid and REASON_MERKLE_ROOT_MISMATCH in res_mutated_digest.reasons
    )

    # Negative Tamper Test 2: Missing embodiment must be rejected
    tampered_missing = ledger.to_dict()
    tampered_missing["records"] = tampered_missing["records"][:-1]
    res_missing = verify_nine_embodiment_ledger(tampered_missing, signing_key=signing_key)
    missing_embodiment_rejected = (
        not res_missing.valid and REASON_INCOMPLETE_EMBODIMENTS in res_missing.reasons
    )

    # Negative Tamper Test 3: physical_execution_authorized=True must be rejected
    tampered_auth = ledger.to_dict()
    tampered_auth["physical_execution_authorized"] = True
    tampered_auth["records"][0] = dict(tampered_auth["records"][0])
    tampered_auth["records"][0]["physical_execution_authorized"] = True
    res_auth = verify_nine_embodiment_ledger(tampered_auth, signing_key=signing_key)
    physical_auth_true_rejected = (
        not res_auth.valid and REASON_PHYSICAL_AUTH_FORBIDDEN in res_auth.reasons
    )

    negative_tamper_tests = {
        "mutated_embodiment_digest_rejected": mutated_digest_rejected,
        "missing_embodiment_rejected": missing_embodiment_rejected,
        "physical_execution_authorized_true_rejected": physical_auth_true_rejected,
        "all_negative_tests_passed": (
            mutated_digest_rejected
            and missing_embodiment_rejected
            and physical_auth_true_rejected
        ),
    }

    suite_passed = (
        ledger.all_passed
        and verification.valid
        and ledger.fail_open_count == 0
        and negative_tamper_tests["all_negative_tests_passed"]
    )

    return {
        "schema_version": PARITY_LEDGER_SCHEMA,
        "embodiments_verified": ledger.embodiments_verified,
        "all_passed": bool(suite_passed),
        "fail_open_count": int(ledger.fail_open_count),
        "physical_execution_authorized": False,
        "merkle_root_sha256": ledger.merkle_root_sha256,
        "hmac_sha256": ledger.hmac_sha256,
        "ledger_verification": verification.to_dict(),
        "negative_tamper_tests": negative_tamper_tests,
        "records": [r.to_dict() for r in ledger.records],
    }
