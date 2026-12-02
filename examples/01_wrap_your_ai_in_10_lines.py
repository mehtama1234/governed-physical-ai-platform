"""Example 01 (ML Engineer): Wrap any untrusted AI policy in a fail-closed safety shield in 10 lines."""

from __future__ import annotations

from gpai import shield_policy


def hallucinating_ai_policy(position: float, velocity: float) -> float:
    # Simulates a rogue AI outputting +999.0 N thrust
    return 999.0 if position > 0.0 else -1.2 * position - 0.4 * velocity


def main() -> None:
    safe_ai = shield_policy(hallucinating_ai_policy, embodiment="conveyor_1d", max_action=2.0)

    d_normal = safe_ai(position=-0.5, velocity=0.1, prev_action=0.0, obs_time_ms=1000.0, now_ms=1010.0, sensor_valid=True)
    d_halluc = safe_ai(position=0.5, velocity=0.1, prev_action=d_normal.safe_action, obs_time_ms=1050.0, now_ms=1060.0, sensor_valid=True)
    d_estop = safe_ai(position=-0.5, velocity=0.1, prev_action=d_halluc.safe_action, obs_time_ms=1100.0, now_ms=1110.0, estop_tripped=True)

    print("Normal tick:       ", d_normal)
    print("Hallucination tick:", d_halluc)
    print("E-Stop tick:       ", d_estop)
    assert abs(d_halluc.safe_action) <= 2.0 and d_halluc.intervened
    assert d_estop.safe_action == 0.0 and d_estop.intervened


if __name__ == "__main__":
    main()
