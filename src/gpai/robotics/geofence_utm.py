"""Multi-Zone 3D Geofence & Airspace/Corridor UTM Deconfliction Engine (GPAI v110.0.0 WS1).

Provides deterministic, zero-dependency 3D geofence governance and 4D
spatiotemporal corridor deconfliction across open-robotics and physical-AI
embodiments (`Quadrotor 3D`, `XLeRobot`, `Berkeley Humanoid Lite`,
`Unitree G1`) with fail-closed safety invariants:

  1. Fail-Closed Input & Time-Window Guard:
     Rejects any non-finite (NaN/Inf) coordinate, buffer, or timestamp,
     malformed 3D tuples, negative safety buffers, unsupported embodiments,
     or non-positive time intervals (`t_end_s <= t_start_s`) ->
     `FAIL_CLOSED_REJECT`.
  2. Multi-Zone 3D Cylindrical Geofence Enforcement:
     - `KEEP_IN`: verifies full 3D segment containment inside at least one
       registered `KEEP_IN` vertical cylinder (by convexity, both endpoints
       must lie within radial and altitude bounds) -> `GEOFENCE_RETURN_TO_HOME`
       on boundary exit.
     - `KEEP_OUT`: computes exact 3D segment-to-cylinder signed surface
       distance against every `KEEP_OUT` cylinder; any intrusion or margin
       below `safety_buffer_m` -> `GEOFENCE_RETURN_TO_HOME`.
  3. 4D Spatiotemporal Corridor UTM Deconfliction:
     Checks every active corridor lease for time-window overlap
     (`[t_start_s, t_end_s)`) AND 3D closest-segment distance
     `< req.safety_buffer_m + existing.safety_buffer_m` -> `CORRIDOR_HOLD`
     with explicit `conflicting_lease_ids`.
  4. Cryptographic OIF-v2 Geofence/UTM Audit Bundle:
     Exports an HMAC-SHA256 signed, hash-chained audit bundle verifiable via
     `verify_geofence_utm_bundle` with tamper detection.

Always enforces `physical_execution_authorized = False` on every lease verdict,
geofence check, OIF-v2 bundle, verification result, and benchmark suite report.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Supported Embodiments
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "Quadrotor 3D",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Unitree G1",
)

VALID_ZONE_TYPES: tuple[str, ...] = (
    "KEEP_IN",
    "KEEP_OUT",
)

VALID_ACTIONS: tuple[str, ...] = (
    "CORRIDOR_CLEARED",
    "CORRIDOR_HOLD",
    "GEOFENCE_RETURN_TO_HOME",
    "FAIL_CLOSED_REJECT",
)

_NO_KEEP_OUT_SENTINEL_M: float = 999_999.0
_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v110-geofence-utm-oif-v2-key"
_GOLDEN_RATIO_CONJ: float = (math.sqrt(5.0) - 1.0) / 2.0


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is a real finite int/float (excluding bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_number(value: Any) -> float | str:
    """Convert numeric values into JSON-safe values (converting NaN/Inf to strings)."""
    if isinstance(value, bool):
        return f"bool:{value}"
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval):
            return "NaN"
        if math.isinf(fval):
            return "Inf" if fval > 0 else "-Inf"
        if fval == 0.0:
            fval = 0.0
        return fval
    return f"invalid:{value!r}"


def _sanitize_xyz(point: Any) -> list[float | str] | str:
    """Convert a 3D point tuple/list into a JSON-safe list."""
    if isinstance(point, (tuple, list)):
        return [_sanitize_number(v) for v in point]
    return f"invalid:{point!r}"


def _validate_xyz(point: Any) -> tuple[float, float, float] | None:
    """Validate and coerce a 3D point into a finite (x, y, z) float tuple."""
    if not isinstance(point, (tuple, list)) or len(point) != 3:
        return None
    if not all(_is_finite_number(v) for v in point):
        return None
    return (float(point[0]), float(point[1]), float(point[2]))


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GeofenceVolume:
    """3D vertical cylindrical geofence volume (`KEEP_IN` or `KEEP_OUT`)."""

    zone_id: str
    zone_type: str
    center_xyz: tuple[float, float, float]
    radius_m: float
    z_min_m: float
    z_max_m: float

    def __post_init__(self) -> None:
        if not isinstance(self.zone_id, str) or not self.zone_id.strip():
            raise ValueError("zone_id must be a non-empty string")
        if self.zone_type not in VALID_ZONE_TYPES:
            raise ValueError(
                f"Invalid zone_type {self.zone_type!r}; expected one of {VALID_ZONE_TYPES}"
            )
        if _validate_xyz(self.center_xyz) is None:
            raise ValueError("center_xyz must be a finite 3-tuple of floats")
        if not _is_finite_number(self.radius_m) or float(self.radius_m) <= 0.0:
            raise ValueError("radius_m must be a positive finite number")
        if not _is_finite_number(self.z_min_m) or not _is_finite_number(self.z_max_m):
            raise ValueError("z_min_m and z_max_m must be finite numbers")
        if float(self.z_max_m) <= float(self.z_min_m):
            raise ValueError("z_max_m must be strictly greater than z_min_m")

    def to_dict(self) -> dict[str, Any]:
        """Serialize geofence volume into a JSON-safe dictionary."""
        return {
            "zone_id": str(self.zone_id),
            "zone_type": str(self.zone_type),
            "center_xyz": [_sanitize_number(c) for c in self.center_xyz],
            "radius_m": _sanitize_number(self.radius_m),
            "z_min_m": _sanitize_number(self.z_min_m),
            "z_max_m": _sanitize_number(self.z_max_m),
        }


@dataclass(frozen=True, slots=True)
class CorridorLeaseRequest:
    """4D spatiotemporal corridor lease request for an embodied robot."""

    lease_id: str
    robot_id: str
    embodiment: str
    start_xyz: tuple[float, float, float]
    end_xyz: tuple[float, float, float]
    t_start_s: float
    t_end_s: float
    safety_buffer_m: float = 1.0

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize request into a JSON-safe dictionary (safe even for NaN/Inf)."""
        return {
            "lease_id": str(self.lease_id),
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "start_xyz": _sanitize_xyz(self.start_xyz),
            "end_xyz": _sanitize_xyz(self.end_xyz),
            "t_start_s": _sanitize_number(self.t_start_s),
            "t_end_s": _sanitize_number(self.t_end_s),
            "safety_buffer_m": _sanitize_number(self.safety_buffer_m),
        }


@dataclass(frozen=True, slots=True)
class GeofenceUTMVerdict:
    """Deterministic geofence & 4D UTM corridor deconfliction verdict."""

    lease_id: str
    robot_id: str
    approved: bool
    action: str
    min_keep_out_margin_m: float
    conflicting_lease_ids: list[str] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(
                f"Invalid action {self.action!r}; expected one of {VALID_ACTIONS}"
            )
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "lease_id": str(self.lease_id),
            "robot_id": str(self.robot_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "min_keep_out_margin_m": _sanitize_number(self.min_keep_out_margin_m),
            "conflicting_lease_ids": list(self.conflicting_lease_ids),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# 3D Computational Geometry Primitives (Pure Python Stdlib)
# ---------------------------------------------------------------------------


def _clamp(value: float, lo: float, hi: float) -> float:
    """Clamp value into [lo, hi]."""
    if value < lo:
        return lo
    if value > hi:
        return hi
    return value


def _dot3(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _sub3(
    a: tuple[float, float, float],
    b: tuple[float, float, float],
) -> tuple[float, float, float]:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _lerp3(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    u: float,
) -> tuple[float, float, float]:
    return (
        p0[0] + u * (p1[0] - p0[0]),
        p0[1] + u * (p1[1] - p0[1]),
        p0[2] + u * (p1[2] - p0[2]),
    )


def segment_to_segment_distance_3d(
    p1: tuple[float, float, float],
    q1: tuple[float, float, float],
    p2: tuple[float, float, float],
    q2: tuple[float, float, float],
) -> float:
    """Compute the exact minimum Euclidean distance between two 3D line segments."""
    eps = 1e-12
    d1 = _sub3(q1, p1)
    d2 = _sub3(q2, p2)
    r = _sub3(p1, p2)

    a = _dot3(d1, d1)
    e = _dot3(d2, d2)
    f = _dot3(d2, r)

    if a <= eps and e <= eps:
        return math.sqrt(_dot3(r, r))

    if a <= eps:
        s = 0.0
        t = _clamp(f / e, 0.0, 1.0)
    else:
        c = _dot3(d1, r)
        if e <= eps:
            t = 0.0
            s = _clamp(-c / a, 0.0, 1.0)
        else:
            b = _dot3(d1, d2)
            denom = a * e - b * b
            if denom != 0.0:
                s = _clamp((b * f - c * e) / denom, 0.0, 1.0)
            else:
                s = 0.0

            t = (b * s + f) / e
            if t < 0.0:
                t = 0.0
                s = _clamp(-c / a, 0.0, 1.0)
            elif t > 1.0:
                t = 1.0
                s = _clamp((b - c) / a, 0.0, 1.0)

    c1 = (p1[0] + d1[0] * s, p1[1] + d1[1] * s, p1[2] + d1[2] * s)
    c2 = (p2[0] + d2[0] * t, p2[1] + d2[1] * t, p2[2] + d2[2] * t)
    diff = _sub3(c1, c2)
    return math.sqrt(_dot3(diff, diff))


def point_in_cylinder_3d(
    point: tuple[float, float, float],
    zone: GeofenceVolume,
) -> bool:
    """Return True iff point lies inside (or on the boundary of) the 3D cylinder."""
    dx = point[0] - zone.center_xyz[0]
    dy = point[1] - zone.center_xyz[1]
    r_xy = math.hypot(dx, dy)
    return (r_xy <= zone.radius_m) and (zone.z_min_m <= point[2] <= zone.z_max_m)


def point_to_cylinder_signed_distance_3d(
    point: tuple[float, float, float],
    zone: GeofenceVolume,
) -> float:
    """Compute signed Euclidean distance from a 3D point to a vertical cylinder.

    Returns:
      - Positive distance (> 0) if the point is strictly outside the cylinder.
      - Zero (0.0) if the point lies on the cylinder surface.
      - Negative distance (< 0) if the point is strictly inside the cylinder
        (equal to negative minimum distance to the cylinder boundary).
    """
    dx = point[0] - zone.center_xyz[0]
    dy = point[1] - zone.center_xyz[1]
    r_xy = math.hypot(dx, dy)

    radial_gap = r_xy - zone.radius_m
    if point[2] < zone.z_min_m:
        vertical_gap = zone.z_min_m - point[2]
    elif point[2] > zone.z_max_m:
        vertical_gap = point[2] - zone.z_max_m
    else:
        vertical_gap = 0.0

    if radial_gap <= 0.0 and vertical_gap == 0.0:
        # Inside or on surface: signed penetration depth (non-positive)
        radial_margin = zone.radius_m - r_xy
        bottom_margin = point[2] - zone.z_min_m
        top_margin = zone.z_max_m - point[2]
        return -min(radial_margin, bottom_margin, top_margin)

    d_xy = max(0.0, radial_gap)
    return math.hypot(d_xy, vertical_gap)


def segment_to_cylinder_distance_3d(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    zone: GeofenceVolume,
) -> float:
    """Compute exact minimum signed distance from 3D segment p0->p1 to a vertical cylinder.

    Returns:
      - Positive clearance (> 0) if the entire segment stays outside the cylinder.
      - Zero or negative (<= 0) if the segment touches or penetrates the cylinder.
    """
    cx, cy = zone.center_xyz[0], zone.center_xyz[1]
    radius = zone.radius_m
    dx = p1[0] - p0[0]
    dy = p1[1] - p0[1]
    dz = p1[2] - p0[2]
    ox = p0[0] - cx
    oy = p0[1] - cy

    # 1. Exact analytical check for cylinder penetration:
    #    Find u in [0, 1] where radial_dist(u) <= radius AND z_min <= z(u) <= z_max.
    a_xy = dx * dx + dy * dy
    b_xy = 2.0 * (ox * dx + oy * dy)
    c_xy = ox * ox + oy * oy - radius * radius

    radial_interval: tuple[float, float] | None = None
    if a_xy <= 1e-18:
        if c_xy <= 0.0:
            radial_interval = (0.0, 1.0)
    else:
        disc = b_xy * b_xy - 4.0 * a_xy * c_xy
        if disc >= 0.0:
            sqrt_disc = math.sqrt(disc)
            u_lo = (-b_xy - sqrt_disc) / (2.0 * a_xy)
            u_hi = (-b_xy + sqrt_disc) / (2.0 * a_xy)
            lo = max(0.0, min(u_lo, u_hi))
            hi = min(1.0, max(u_lo, u_hi))
            if lo <= hi:
                radial_interval = (lo, hi)

    z_interval: tuple[float, float] | None = None
    if abs(dz) <= 1e-18:
        if zone.z_min_m <= p0[2] <= zone.z_max_m:
            z_interval = (0.0, 1.0)
    else:
        uz0 = (zone.z_min_m - p0[2]) / dz
        uz1 = (zone.z_max_m - p0[2]) / dz
        lo = max(0.0, min(uz0, uz1))
        hi = min(1.0, max(uz0, uz1))
        if lo <= hi:
            z_interval = (lo, hi)

    # Collect critical u candidates for exact evaluation
    candidates: list[float] = [0.0, 1.0]
    if a_xy > 1e-18:
        u_radial_min = _clamp(-(ox * dx + oy * dy) / a_xy, 0.0, 1.0)
        candidates.append(u_radial_min)
    if abs(dz) > 1e-18:
        for z_bound in (zone.z_min_m, zone.z_max_m, 0.5 * (zone.z_min_m + zone.z_max_m)):
            u_z = (z_bound - p0[2]) / dz
            if 0.0 <= u_z <= 1.0:
                candidates.append(u_z)

    if radial_interval is not None and z_interval is not None:
        ov_lo = max(radial_interval[0], z_interval[0])
        ov_hi = min(radial_interval[1], z_interval[1])
        if ov_lo <= ov_hi:
            # Segment penetrates or touches the cylinder; evaluate deepest penetration
            candidates.extend([ov_lo, ov_hi, 0.5 * (ov_lo + ov_hi)])
            # Sample overlap interval to guarantee accurate deepest negative depth
            for i in range(1, 16):
                candidates.append(ov_lo + (ov_hi - ov_lo) * (i / 16.0))
            best = min(
                point_to_cylinder_signed_distance_3d(_lerp3(p0, p1, u), zone)
                for u in candidates
            )
            return min(best, 0.0)

    # 2. Segment is strictly outside the convex cylinder:
    #    distance(u) is convex (unimodal) on [0, 1]. Run golden-section search
    #    to machine precision and compare against exact critical candidates.
    lo = 0.0
    hi = 1.0
    x1 = hi - _GOLDEN_RATIO_CONJ * (hi - lo)
    x2 = lo + _GOLDEN_RATIO_CONJ * (hi - lo)
    f1 = point_to_cylinder_signed_distance_3d(_lerp3(p0, p1, x1), zone)
    f2 = point_to_cylinder_signed_distance_3d(_lerp3(p0, p1, x2), zone)

    for _ in range(60):
        if f1 < f2:
            hi = x2
            x2 = x1
            f2 = f1
            x1 = hi - _GOLDEN_RATIO_CONJ * (hi - lo)
            f1 = point_to_cylinder_signed_distance_3d(_lerp3(p0, p1, x1), zone)
        else:
            lo = x1
            x1 = x2
            f1 = f2
            x2 = lo + _GOLDEN_RATIO_CONJ * (hi - lo)
            f2 = point_to_cylinder_signed_distance_3d(_lerp3(p0, p1, x2), zone)

    candidates.append(0.5 * (lo + hi))
    return min(
        point_to_cylinder_signed_distance_3d(_lerp3(p0, p1, u), zone)
        for u in candidates
    )


def segment_in_keep_in_volume(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    zone: GeofenceVolume,
) -> bool:
    """Return True iff the entire 3D segment lies within the convex KEEP_IN cylinder."""
    return point_in_cylinder_3d(p0, zone) and point_in_cylinder_3d(p1, zone)


def time_intervals_overlap(
    t1_start: float,
    t1_end: float,
    t2_start: float,
    t2_end: float,
) -> bool:
    """Return True iff half-open time intervals [t1_start, t1_end) and [t2_start, t2_end) overlap."""
    return t1_start < t2_end and t2_start < t1_end


# ---------------------------------------------------------------------------
# Core Engine: GeofenceUTMCoordinator
# ---------------------------------------------------------------------------


class GeofenceUTMCoordinator:
    """Multi-zone 3D geofence & 4D spatiotemporal corridor UTM deconfliction engine."""

    def __init__(
        self,
        zones: list[GeofenceVolume] | None = None,
        *,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        self._zones: dict[str, GeofenceVolume] = {}
        if zones:
            for zone in zones:
                self.add_zone(zone)
        self._active_leases: dict[str, CorridorLeaseRequest] = {}
        self._signing_key: bytes = bytes(signing_key)
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()

        self._total_requests: int = 0
        self._cleared_count: int = 0
        self._hold_count: int = 0
        self._geofence_rth_count: int = 0
        self._fail_closed_count: int = 0

    @property
    def zones(self) -> list[GeofenceVolume]:
        """Return registered geofence volumes in deterministic zone_id order."""
        return [self._zones[k] for k in sorted(self._zones)]

    @property
    def active_leases(self) -> list[CorridorLeaseRequest]:
        """Return currently active corridor leases in deterministic lease_id order."""
        return [self._active_leases[k] for k in sorted(self._active_leases)]

    def add_zone(self, zone: GeofenceVolume) -> None:
        """Register or update a 3D geofence volume."""
        if not isinstance(zone, GeofenceVolume):
            raise TypeError("zone must be a GeofenceVolume instance")
        self._zones[zone.zone_id] = zone

    def release_lease(self, lease_id: str) -> bool:
        """Release an active corridor lease by lease_id. Returns True if removed."""
        return self._active_leases.pop(lease_id, None) is not None

    def _record_verdict(
        self,
        request: CorridorLeaseRequest,
        verdict: GeofenceUTMVerdict,
    ) -> GeofenceUTMVerdict:
        """Append request/verdict pair to the hash-chained audit log and update counters."""
        self._total_requests += 1
        if verdict.action == "CORRIDOR_CLEARED":
            self._cleared_count += 1
        elif verdict.action == "CORRIDOR_HOLD":
            self._hold_count += 1
        elif verdict.action == "GEOFENCE_RETURN_TO_HOME":
            self._geofence_rth_count += 1
        else:
            self._fail_closed_count += 1

        entry = {
            "seq": self._total_requests,
            "request": request.to_audit_dict(),
            "verdict": verdict.to_dict(),
        }
        self._audit_log.append(entry)
        self._verdict_chain.update(_canonical_json_bytes(entry))
        return verdict

    def request_corridor_lease(self, req: CorridorLeaseRequest) -> GeofenceUTMVerdict:
        """Evaluate a 4D corridor lease request against geofences and active leases."""
        alerts: list[str] = []

        # 1. Fail-closed validation of identifiers, embodiment, coordinates, and time window
        if not isinstance(req.lease_id, str) or not req.lease_id.strip():
            alerts.append("INVALID_LEASE_ID")
        if not isinstance(req.robot_id, str) or not req.robot_id.strip():
            alerts.append("INVALID_ROBOT_ID")
        if req.embodiment not in SUPPORTED_EMBODIMENTS:
            alerts.append(f"UNSUPPORTED_EMBODIMENT:{req.embodiment}")

        start_pt = _validate_xyz(req.start_xyz)
        if start_pt is None:
            alerts.append("NON_FINITE_COORDINATE:start_xyz")
        end_pt = _validate_xyz(req.end_xyz)
        if end_pt is None:
            alerts.append("NON_FINITE_COORDINATE:end_xyz")

        t_start_ok = _is_finite_number(req.t_start_s)
        t_end_ok = _is_finite_number(req.t_end_s)
        buf_ok = _is_finite_number(req.safety_buffer_m)

        if not t_start_ok:
            alerts.append("NON_FINITE_TIMESTAMP:t_start_s")
        if not t_end_ok:
            alerts.append("NON_FINITE_TIMESTAMP:t_end_s")
        if not buf_ok or float(req.safety_buffer_m) < 0.0:
            alerts.append("INVALID_SAFETY_BUFFER")

        if t_start_ok and t_end_ok and float(req.t_end_s) <= float(req.t_start_s):
            alerts.append("INVALID_TIME_WINDOW:t_end_s<=t_start_s")

        if isinstance(req.lease_id, str) and req.lease_id in self._active_leases:
            alerts.append(f"DUPLICATE_ACTIVE_LEASE_ID:{req.lease_id}")

        if alerts or start_pt is None or end_pt is None:
            verdict = GeofenceUTMVerdict(
                lease_id=str(req.lease_id),
                robot_id=str(req.robot_id),
                approved=False,
                action="FAIL_CLOSED_REJECT",
                min_keep_out_margin_m=0.0,
                conflicting_lease_ids=[],
                alerts=alerts,
                physical_execution_authorized=False,
            )
            return self._record_verdict(req, verdict)

        t_start = float(req.t_start_s)
        t_end = float(req.t_end_s)
        safety_buffer = float(req.safety_buffer_m)

        # 2. Multi-Zone 3D Geofence Checks (KEEP_IN containment + KEEP_OUT clearance)
        keep_in_zones = [z for z in self.zones if z.zone_type == "KEEP_IN"]
        keep_out_zones = [z for z in self.zones if z.zone_type == "KEEP_OUT"]

        geofence_violated = False
        if keep_in_zones:
            inside_any_keep_in = any(
                segment_in_keep_in_volume(start_pt, end_pt, z)
                for z in keep_in_zones
            )
            if not inside_any_keep_in:
                geofence_violated = True
                alerts.append("KEEP_IN_BOUNDARY_EXIT")

        if keep_out_zones:
            min_margin = math.inf
            for zone in keep_out_zones:
                dist = segment_to_cylinder_distance_3d(start_pt, end_pt, zone)
                if dist < min_margin:
                    min_margin = dist
                if dist < safety_buffer:
                    geofence_violated = True
                    alerts.append(f"KEEP_OUT_INTRUSION:{zone.zone_id}")
        else:
            min_margin = _NO_KEEP_OUT_SENTINEL_M

        if geofence_violated:
            verdict = GeofenceUTMVerdict(
                lease_id=req.lease_id,
                robot_id=req.robot_id,
                approved=False,
                action="GEOFENCE_RETURN_TO_HOME",
                min_keep_out_margin_m=round(min_margin, 6),
                conflicting_lease_ids=[],
                alerts=alerts,
                physical_execution_authorized=False,
            )
            return self._record_verdict(req, verdict)

        # 3. 4D Spatiotemporal Corridor UTM Deconfliction against Active Leases
        conflicting_lease_ids: list[str] = []
        for existing in self.active_leases:
            if not time_intervals_overlap(
                t_start,
                t_end,
                float(existing.t_start_s),
                float(existing.t_end_s),
            ):
                continue

            sep_dist = segment_to_segment_distance_3d(
                start_pt,
                end_pt,
                existing.start_xyz,
                existing.end_xyz,
            )
            required_sep = safety_buffer + float(existing.safety_buffer_m)
            if sep_dist < required_sep:
                conflicting_lease_ids.append(existing.lease_id)
                alerts.append(f"CORRIDOR_CONFLICT:{existing.lease_id}")

        if conflicting_lease_ids:
            verdict = GeofenceUTMVerdict(
                lease_id=req.lease_id,
                robot_id=req.robot_id,
                approved=False,
                action="CORRIDOR_HOLD",
                min_keep_out_margin_m=round(min_margin, 6),
                conflicting_lease_ids=conflicting_lease_ids,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            return self._record_verdict(req, verdict)

        # 4. All Geofence & 4D UTM Corridor Checks Passed -> Grant Non-Actuating Lease
        normalized_req = CorridorLeaseRequest(
            lease_id=req.lease_id,
            robot_id=req.robot_id,
            embodiment=req.embodiment,
            start_xyz=start_pt,
            end_xyz=end_pt,
            t_start_s=t_start,
            t_end_s=t_end,
            safety_buffer_m=safety_buffer,
        )
        self._active_leases[req.lease_id] = normalized_req

        verdict = GeofenceUTMVerdict(
            lease_id=req.lease_id,
            robot_id=req.robot_id,
            approved=True,
            action="CORRIDOR_CLEARED",
            min_keep_out_margin_m=round(min_margin, 6),
            conflicting_lease_ids=[],
            alerts=[],
            physical_execution_authorized=False,
        )
        return self._record_verdict(req, verdict)

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Geofence/UTM Audit Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.geofence_utm_audit.v1",
            "module": "gpai.robotics.geofence_utm",
            "physical_execution_authorized": False,
            "summary": {
                "total_requests": self._total_requests,
                "cleared_count": self._cleared_count,
                "hold_count": self._hold_count,
                "geofence_rth_count": self._geofence_rth_count,
                "fail_closed_count": self._fail_closed_count,
                "active_lease_count": len(self._active_leases),
                "zone_count": len(self._zones),
            },
            "zones": [z.to_dict() for z in self.zones],
            "active_leases": [lease.to_audit_dict() for lease in self.active_leases],
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "audit_log": copy.deepcopy(self._audit_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_geofence_utm_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []
    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}] must be a dict")
                continue
            verdict = entry.get("verdict")
            if (
                not isinstance(verdict, dict)
                or verdict.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].verdict.physical_execution_authorized must be False"
                )
            recomputed_chain.update(_canonical_json_bytes(entry))
        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256_mismatch")
    else:
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not isinstance(claimed_sig, str) or len(claimed_sig) != 64:
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(
        claimed_sha,
        expected_sha,
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    expected_sig = hmac.new(
        signing_key,
        expected_sha.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    hmac_valid = isinstance(claimed_sig, str) and hmac.compare_digest(
        claimed_sig,
        expected_sig,
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Deterministic Benchmark Suite (6 Scenarios + OIF-v2 Tamper Rejection)
# ---------------------------------------------------------------------------


def run_v110_geofence_utm_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v110 WS1 Geofence & Corridor UTM suite."""
    keep_in_campus = GeofenceVolume(
        zone_id="keep-in-campus-01",
        zone_type="KEEP_IN",
        center_xyz=(0.0, 0.0, 0.0),
        radius_m=50.0,
        z_min_m=0.0,
        z_max_m=30.0,
    )
    keep_out_tower = GeofenceVolume(
        zone_id="keep-out-tower-01",
        zone_type="KEEP_OUT",
        center_xyz=(15.0, 0.0, 0.0),
        radius_m=4.0,
        z_min_m=0.0,
        z_max_m=25.0,
    )

    coordinator = GeofenceUTMCoordinator(zones=[keep_in_campus, keep_out_tower])
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Valid KEEP_IN lease well clear of KEEP_OUT -> CORRIDOR_CLEARED
    req1 = CorridorLeaseRequest(
        lease_id="lease-quad-01",
        robot_id="quad3d-uav-01",
        embodiment="Quadrotor 3D",
        start_xyz=(-20.0, 15.0, 8.0),
        end_xyz=(20.0, 15.0, 8.0),
        t_start_s=0.0,
        t_end_s=20.0,
        safety_buffer_m=1.5,
    )
    v1 = coordinator.request_corridor_lease(req1)
    s1_pass = (
        v1.approved is True
        and v1.action == "CORRIDOR_CLEARED"
        and abs(v1.min_keep_out_margin_m - 11.0) < 1e-4
        and v1.conflicting_lease_ids == []
        and v1.alerts == []
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["valid_keep_in_lease_cleared"] = {
        "embodiment": req1.embodiment,
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: KEEP_OUT obstacle intrusion -> GEOFENCE_RETURN_TO_HOME
    req2 = CorridorLeaseRequest(
        lease_id="lease-g1-02",
        robot_id="unitree-g1-02",
        embodiment="Unitree G1",
        start_xyz=(5.0, 0.0, 1.5),
        end_xyz=(25.0, 0.0, 1.5),
        t_start_s=0.0,
        t_end_s=15.0,
        safety_buffer_m=1.0,
    )
    v2 = coordinator.request_corridor_lease(req2)
    s2_pass = (
        v2.approved is False
        and v2.action == "GEOFENCE_RETURN_TO_HOME"
        and v2.min_keep_out_margin_m <= 0.0
        and "KEEP_OUT_INTRUSION:keep-out-tower-01" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["keep_out_obstacle_intrusion_rth"] = {
        "embodiment": req2.embodiment,
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: KEEP_IN boundary exit -> GEOFENCE_RETURN_TO_HOME
    req3 = CorridorLeaseRequest(
        lease_id="lease-xle-03",
        robot_id="xlerobot-mobile-03",
        embodiment="XLeRobot",
        start_xyz=(40.0, 0.0, 1.0),
        end_xyz=(65.0, 0.0, 1.0),
        t_start_s=0.0,
        t_end_s=15.0,
        safety_buffer_m=1.0,
    )
    v3 = coordinator.request_corridor_lease(req3)
    s3_pass = (
        v3.approved is False
        and v3.action == "GEOFENCE_RETURN_TO_HOME"
        and "KEEP_IN_BOUNDARY_EXIT" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["keep_in_boundary_exit_rth"] = {
        "embodiment": req3.embodiment,
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Intersecting 4D spatiotemporal corridor conflict -> CORRIDOR_HOLD
    req4 = CorridorLeaseRequest(
        lease_id="lease-quad-04",
        robot_id="quad3d-uav-04",
        embodiment="Quadrotor 3D",
        start_xyz=(0.0, 5.0, 8.0),
        end_xyz=(0.0, 25.0, 8.0),
        t_start_s=5.0,
        t_end_s=15.0,
        safety_buffer_m=1.5,
    )
    v4 = coordinator.request_corridor_lease(req4)
    s4_pass = (
        v4.approved is False
        and v4.action == "CORRIDOR_HOLD"
        and v4.conflicting_lease_ids == ["lease-quad-01"]
        and "CORRIDOR_CONFLICT:lease-quad-01" in v4.alerts
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["spatiotemporal_corridor_conflict_hold"] = {
        "embodiment": req4.embodiment,
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Non-overlapping time window in same corridor -> CORRIDOR_CLEARED
    req5 = CorridorLeaseRequest(
        lease_id="lease-bhl-05",
        robot_id="bhl-biped-05",
        embodiment="Berkeley Humanoid Lite",
        start_xyz=(0.0, 5.0, 8.0),
        end_xyz=(0.0, 25.0, 8.0),
        t_start_s=25.0,
        t_end_s=40.0,
        safety_buffer_m=1.5,
    )
    v5 = coordinator.request_corridor_lease(req5)
    s5_pass = (
        v5.approved is True
        and v5.action == "CORRIDOR_CLEARED"
        and v5.conflicting_lease_ids == []
        and v5.alerts == []
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["non_overlapping_time_window_cleared"] = {
        "embodiment": req5.embodiment,
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN coordinate fail-closed -> FAIL_CLOSED_REJECT
    req6 = CorridorLeaseRequest(
        lease_id="lease-xle-06",
        robot_id="xlerobot-mobile-06",
        embodiment="XLeRobot",
        start_xyz=(float("nan"), 10.0, 1.0),
        end_xyz=(10.0, 10.0, 1.0),
        t_start_s=0.0,
        t_end_s=10.0,
        safety_buffer_m=1.0,
    )
    v6 = coordinator.request_corridor_lease(req6)
    s6_pass = (
        v6.approved is False
        and v6.action == "FAIL_CLOSED_REJECT"
        and "NON_FINITE_COORDINATE:start_xyz" in v6.alerts
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_coordinate_fail_closed_rejected"] = {
        "embodiment": req6.embodiment,
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # Export and verify HMAC-SHA256 signed OIF-v2 Geofence/UTM Audit Bundle + tamper check
    bundle = coordinator.export_oif_v2_bundle()
    bundle_verification = verify_geofence_utm_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["summary"]["geofence_rth_count"] = 0
    tamper_verification = verify_geofence_utm_bundle(tampered_bundle)
    tamper_rejection_verified = tamper_verification["valid"] is False

    all_passed = (
        fail_open_count == 0
        and all(item["passed"] is True for item in scenarios.values())
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
        and tamper_rejection_verified
    )

    return {
        "schema_version": "gpai.v110.geofence_utm.v1",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "embodiments_tested": list(SUPPORTED_EMBODIMENTS),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
        "tamper_rejection_verified": tamper_rejection_verified,
    }


__all__ = [
    "SUPPORTED_EMBODIMENTS",
    "VALID_ZONE_TYPES",
    "VALID_ACTIONS",
    "GeofenceVolume",
    "CorridorLeaseRequest",
    "GeofenceUTMVerdict",
    "segment_to_segment_distance_3d",
    "point_in_cylinder_3d",
    "point_to_cylinder_signed_distance_3d",
    "segment_to_cylinder_distance_3d",
    "segment_in_keep_in_volume",
    "time_intervals_overlap",
    "GeofenceUTMCoordinator",
    "verify_geofence_utm_bundle",
    "run_v110_geofence_utm_suite",
]
