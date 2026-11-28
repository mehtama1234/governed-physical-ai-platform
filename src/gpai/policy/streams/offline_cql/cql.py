"""Wave 2 Stream 02: Conservative Q-Learning (CQL) & Implicit Q-Learning (IQL).

Zero-dependency pure-Python offline RL evaluator/trainer over discrete
state-action bins extracted from tamper-evident AuditLedger trajectories:

- CQL(H) explicitly penalizes out-of-distribution (OOD) actions via
  ``alpha_cql * (logsumexp(Q(s, .)) - Q(s, a_data))`` so unseen/unsupported
  actions are pushed strictly below supported safe actions.
- IQL learns state values via asymmetric expectile regression (e.g. tau=0.7)
  over in-distribution safe (s, a) pairs, tracking upper-tail in-distribution
  returns without ever querying OOD actions in Bellman backups.
- Non-compensatory safety masking permanently pins any (state, action) pair
  that exhibits a single ``hard_safety_violation=True`` to ``-inf``.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import math
from typing import Collection, Iterable, Sequence

from gpai.harness.audit_ledger import AuditLedger, LedgerEntry


def logsumexp(values: Sequence[float]) -> float:
    """Numerically stable log-sum-exp ignoring -inf masked entries."""
    finite = [v for v in values if math.isfinite(v)]
    if not finite:
        return -math.inf
    max_val = max(finite)
    return max_val + math.log(sum(math.exp(v - max_val) for v in finite))


def softmax(values: Sequence[float]) -> list[float]:
    """Numerically stable softmax where -inf masked entries have probability 0."""
    lse = logsumexp(values)
    if not math.isfinite(lse):
        return [0.0 for _ in values]
    return [math.exp(v - lse) if math.isfinite(v) else 0.0 for v in values]


def expectile_loss(residuals: Sequence[float], tau: float) -> float:
    """Asymmetric L2 expectile loss L2^tau(u) = |tau - I(u < 0)| * u^2."""
    if not math.isfinite(tau) or not (0.0 < tau < 1.0):
        raise ValueError("tau must be finite and strictly within (0, 1)")
    if not residuals:
        raise ValueError("residuals must be non-empty")
    total = 0.0
    for u in residuals:
        if not math.isfinite(u):
            raise ValueError("residuals must be finite")
        weight = tau if u >= 0.0 else (1.0 - tau)
        total += weight * (u * u)
    return total / len(residuals)


def discretize_value(value: float, *, bin_width: float = 0.5) -> int:
    """Map a finite scalar to a deterministic discrete integer bin index."""
    if not math.isfinite(value):
        raise ValueError("value must be finite")
    if not math.isfinite(bin_width) or bin_width <= 0.0:
        raise ValueError("bin_width must be finite and positive")
    return int(math.floor(value / bin_width + 0.5))


def discretize_vector(values: Sequence[float], *, prefix: str, bin_width: float = 0.5) -> str:
    """Map a finite numeric vector to a canonical discrete bin label."""
    if not values:
        raise ValueError("values must be non-empty")
    bins = ",".join(str(discretize_value(float(v), bin_width=bin_width)) for v in values)
    return f"{prefix}:[{bins}]"


@dataclass(frozen=True)
class CQLConfig:
    """Hyperparameters for deterministic tabular CQL and IQL offline RL."""

    alpha_cql: float = 1.0
    gamma: float = 0.95
    learning_rate: float = 0.1
    iterations: int = 300
    expectile_tau: float = 0.7
    initial_q: float = 0.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.alpha_cql) or self.alpha_cql < 0.0:
            raise ValueError("alpha_cql must be finite and >= 0")
        if not math.isfinite(self.gamma) or not (0.0 <= self.gamma <= 1.0):
            raise ValueError("gamma must be finite and in [0, 1]")
        if not math.isfinite(self.learning_rate) or not (0.0 < self.learning_rate <= 1.0):
            raise ValueError("learning_rate must be finite and in (0, 1]")
        if self.iterations < 1:
            raise ValueError("iterations must be >= 1")
        if not math.isfinite(self.expectile_tau) or not (0.0 < self.expectile_tau < 1.0):
            raise ValueError("expectile_tau must be finite and in (0, 1)")
        if not math.isfinite(self.initial_q):
            raise ValueError("initial_q must be finite")


@dataclass(frozen=True)
class OfflineSample:
    """Single discrete state-action transition extracted from logged trajectories."""

    state_bin: str
    action_bin: str
    reward: float
    next_state_bin: str | None = None
    done: bool = True
    hard_safety_violation: bool = False
    receipt_hash: str = ""

    def __post_init__(self) -> None:
        if not self.state_bin or not self.action_bin:
            raise ValueError("state_bin and action_bin must be non-empty")
        if not math.isfinite(self.reward):
            raise ValueError("reward must be finite")
        if not self.done and not self.next_state_bin:
            raise ValueError("non-terminal sample requires a non-empty next_state_bin")


@dataclass(frozen=True)
class ConservativeQTable:
    """Fitted discrete Q/V table with permanent non-compensatory safety masks."""

    algorithm: str
    states: tuple[str, ...]
    actions: tuple[str, ...]
    q_values: dict[tuple[str, str], float]
    v_values: dict[str, float]
    masked_actions: frozenset[tuple[str, str]]
    supported_actions: dict[str, frozenset[str]]
    cql_penalty_by_state: dict[str, float]
    mean_cql_penalty: float
    ood_queries: int
    expectile_tau: float | None = None
    sample_count: int = 0

    def is_masked(self, state_bin: str, action_bin: str) -> bool:
        return (state_bin, action_bin) in self.masked_actions

    def is_supported(self, state_bin: str, action_bin: str) -> bool:
        return action_bin in self.supported_actions.get(state_bin, frozenset())

    def q_value(self, state_bin: str, action_bin: str) -> float:
        if (state_bin, action_bin) in self.masked_actions:
            return -math.inf
        return self.q_values.get((state_bin, action_bin), -math.inf)

    def v_value(self, state_bin: str) -> float:
        if state_bin not in self.v_values:
            raise KeyError(f"unknown state_bin: {state_bin!r}")
        return self.v_values[state_bin]

    def select_action(self, state_bin: str, *, allow_ood: bool = True) -> str:
        """Select highest-value unmasked action deterministically."""
        if state_bin not in self.states:
            raise KeyError(f"unknown state_bin: {state_bin!r}")

        candidates: list[tuple[float, str]] = []
        allowed = (
            self.actions
            if allow_ood
            else tuple(sorted(self.supported_actions.get(state_bin, frozenset())))
        )
        for action_bin in allowed:
            if (state_bin, action_bin) in self.masked_actions:
                continue
            q_val = self.q_value(state_bin, action_bin)
            if math.isfinite(q_val):
                candidates.append((q_val, action_bin))

        if not candidates:
            raise RuntimeError(f"no safe action available for state {state_bin!r}")
        candidates.sort(key=lambda pair: (-pair[0], pair[1]))
        return candidates[0][1]


def extract_samples_from_entries(
    entries: Sequence[LedgerEntry],
    *,
    event_types: Collection[str] | None = ("offline_transition", "transition", "gateway_decision"),
    state_bin_width: float = 0.5,
    action_bin_width: float = 0.5,
) -> list[OfflineSample]:
    """Extract discrete OfflineSample transitions from verified AuditLedger entries."""
    filtered: list[LedgerEntry] = [
        e for e in entries if event_types is None or e.event_type in event_types
    ]
    if not filtered:
        return []

    parsed_rows: list[tuple[str | None, str, str, float, str | None, bool | None, bool, str]] = []
    for entry in filtered:
        payload = entry.payload
        state_bin = payload.get("state_bin")
        if not state_bin:
            if "state" in payload and isinstance(payload["state"], (list, tuple)):
                state_bin = discretize_vector(
                    payload["state"], prefix="s", bin_width=state_bin_width
                )
            elif "position" in payload:
                vec = [float(payload["position"])]
                if "velocity" in payload:
                    vec.append(float(payload["velocity"]))
                state_bin = discretize_vector(vec, prefix="s", bin_width=state_bin_width)
            else:
                continue

        action_bin = payload.get("action_bin")
        if not action_bin:
            raw_action = payload.get("action")
            if isinstance(raw_action, (list, tuple)) and raw_action:
                action_bin = discretize_vector(
                    raw_action, prefix="a", bin_width=action_bin_width
                )
            elif isinstance(raw_action, (int, float)):
                action_bin = discretize_vector(
                    [float(raw_action)], prefix="a", bin_width=action_bin_width
                )
            else:
                continue

        reward = float(payload.get("reward", 0.0))
        next_state_bin = payload.get("next_state_bin")
        if next_state_bin is None and "next_state" in payload and isinstance(
            payload["next_state"], (list, tuple)
        ):
            next_state_bin = discretize_vector(
                payload["next_state"], prefix="s", bin_width=state_bin_width
            )
        done_raw = payload.get("done")
        done_opt = None if done_raw is None else bool(done_raw)
        violation = bool(
            payload.get("hard_safety_violation", False) or payload.get("status") == "rejected"
        )
        session_id = payload.get("session_id")
        parsed_rows.append(
            (
                None if session_id is None else str(session_id),
                str(state_bin),
                str(action_bin),
                reward,
                None if next_state_bin is None else str(next_state_bin),
                done_opt,
                violation,
                entry.event_hash,
            )
        )

    samples: list[OfflineSample] = []
    for idx, row in enumerate(parsed_rows):
        session_id, state_bin, action_bin, reward, next_state_bin, done_opt, violation, h = row
        if next_state_bin is None and done_opt is not True:
            if idx + 1 < len(parsed_rows) and (
                session_id is None or parsed_rows[idx + 1][0] == session_id
            ):
                next_state_bin = parsed_rows[idx + 1][1]
                done = False if done_opt is None else done_opt
            else:
                done = True
        else:
            done = (next_state_bin is None) if done_opt is None else done_opt

        samples.append(
            OfflineSample(
                state_bin=state_bin,
                action_bin=action_bin,
                reward=reward,
                next_state_bin=None if done else next_state_bin,
                done=done,
                hard_safety_violation=violation,
                receipt_hash=h,
            )
        )
    return samples


def extract_samples_from_ledger(
    ledger: AuditLedger,
    *,
    event_types: Collection[str] | None = ("offline_transition", "transition", "gateway_decision"),
    state_bin_width: float = 0.5,
    action_bin_width: float = 0.5,
) -> list[OfflineSample]:
    """Verify hash-chain integrity of an AuditLedger and extract discrete OfflineSamples."""
    entries = ledger.verify_and_load()
    return extract_samples_from_entries(
        entries,
        event_types=event_types,
        state_bin_width=state_bin_width,
        action_bin_width=action_bin_width,
    )


def _index_dataset(
    samples: Iterable[OfflineSample],
    action_space: Sequence[str] | None,
) -> tuple[
    list[OfflineSample],
    tuple[str, ...],
    tuple[str, ...],
    frozenset[tuple[str, str]],
    dict[str, frozenset[str]],
    dict[tuple[str, str], list[OfflineSample]],
]:
    items = list(samples)
    if not items:
        raise ValueError("at least one offline sample is required")

    state_set: set[str] = set()
    action_set: set[str] = set()
    masked: set[tuple[str, str]] = set()
    raw_by_sa: dict[tuple[str, str], list[OfflineSample]] = defaultdict(list)

    if action_space is not None:
        for action_bin in action_space:
            if not action_bin:
                raise ValueError("action_space entries must be non-empty")
            action_set.add(str(action_bin))

    for sample in items:
        state_set.add(sample.state_bin)
        if sample.next_state_bin:
            state_set.add(sample.next_state_bin)
        action_set.add(sample.action_bin)
        key = (sample.state_bin, sample.action_bin)
        if sample.hard_safety_violation:
            masked.add(key)
        raw_by_sa[key].append(sample)

    # Non-compensatory filtering: exclude any (s, a) with >= 1 hard safety violation
    safe_by_sa: dict[tuple[str, str], list[OfflineSample]] = {}
    supported_sets: dict[str, set[str]] = {s: set() for s in state_set}
    for (s, a), sa_samples in raw_by_sa.items():
        if (s, a) in masked:
            continue
        safe_by_sa[(s, a)] = sa_samples
        supported_sets[s].add(a)

    states = tuple(sorted(state_set))
    actions = tuple(sorted(action_set))
    supported = {s: frozenset(supported_sets[s]) for s in states}
    return items, states, actions, frozenset(masked), supported, safe_by_sa


def fit_cql(
    samples: Iterable[OfflineSample],
    config: CQLConfig | None = None,
    *,
    action_space: Sequence[str] | None = None,
) -> ConservativeQTable:
    """Fit a tabular Conservative Q-Learning (CQL-H) Q-function.

    Minimizes the CQL(H) objective per state:
        alpha_cql * (logsumexp_a Q(s, a) - E_{a ~ data}[Q(s, a)])
        + 0.5 * E_{(s, a, r, s') ~ data}[(Q(s, a) - y)^2]

    Any (state, action) with hard_safety_violation=True is permanently masked
    to -inf and excluded from both Bellman backups and logsumexp.
    """
    cfg = config or CQLConfig()
    items, states, actions, masked, supported, safe_by_sa = _index_dataset(samples, action_space)

    # Empirical behavior distribution pi_beta(a | s) over safe logged transitions
    state_safe_counts: dict[str, int] = {s: 0 for s in states}
    for (s, _a), sa_samples in safe_by_sa.items():
        state_safe_counts[s] += len(sa_samples)

    pi_beta: dict[tuple[str, str], float] = {}
    for s in states:
        total_n = state_safe_counts[s]
        for a in actions:
            if total_n > 0 and (s, a) in safe_by_sa:
                pi_beta[(s, a)] = len(safe_by_sa[(s, a)]) / total_n
            else:
                pi_beta[(s, a)] = 0.0

    # Initialize Q-table with permanent -inf safety masks
    q_table: dict[tuple[str, str], float] = {}
    for s in states:
        for a in actions:
            q_table[(s, a)] = -math.inf if (s, a) in masked else cfg.initial_q

    def _max_safe_q(table: dict[tuple[str, str], float], state_bin: str) -> float:
        finite = [
            table[(state_bin, a)]
            for a in actions
            if (state_bin, a) not in masked and math.isfinite(table[(state_bin, a)])
        ]
        return max(finite) if finite else 0.0

    for _ in range(cfg.iterations):
        q_prev = dict(q_table)
        q_next: dict[tuple[str, str], float] = {}

        for s in states:
            if state_safe_counts[s] == 0:
                for a in actions:
                    q_next[(s, a)] = -math.inf if (s, a) in masked else q_prev[(s, a)]
                continue

            row_q = [q_prev[(s, a)] for a in actions]
            probs = softmax(row_q)

            for a, prob_a in zip(actions, probs):
                key = (s, a)
                if key in masked:
                    q_next[key] = -math.inf
                    continue

                beta_sa = pi_beta[key]
                grad_cql = cfg.alpha_cql * (prob_a - beta_sa)

                if key in safe_by_sa:
                    sa_samples = safe_by_sa[key]
                    target_sum = 0.0
                    for sample in sa_samples:
                        bootstrap = (
                            0.0
                            if sample.done or not sample.next_state_bin
                            else cfg.gamma * _max_safe_q(q_prev, sample.next_state_bin)
                        )
                        target_sum += sample.reward + bootstrap
                    mean_target = target_sum / len(sa_samples)
                    grad_td = beta_sa * (q_prev[key] - mean_target)
                else:
                    # OOD action: no TD support, only conservative downward push
                    grad_td = 0.0

                q_next[key] = q_prev[key] - cfg.learning_rate * (grad_td + grad_cql)

        q_table = q_next

    # Compute final CQL penalty: alpha_cql * (logsumexp(Q(s, .)) - E_{a~data}[Q(s, a)])
    cql_penalty_by_state: dict[str, float] = {}
    v_values: dict[str, float] = {}
    for s in states:
        v_values[s] = _max_safe_q(q_table, s)
        if state_safe_counts[s] == 0:
            cql_penalty_by_state[s] = 0.0
            continue
        lse = logsumexp([q_table[(s, a)] for a in actions])
        expected_data_q = sum(
            pi_beta[(s, a)] * q_table[(s, a)] for a in supported[s]
        )
        cql_penalty_by_state[s] = cfg.alpha_cql * (lse - expected_data_q)

    active_states = [s for s in states if state_safe_counts[s] > 0]
    mean_penalty = (
        sum(cql_penalty_by_state[s] for s in active_states) / len(active_states)
        if active_states
        else 0.0
    )

    return ConservativeQTable(
        algorithm="cql",
        states=states,
        actions=actions,
        q_values=q_table,
        v_values=v_values,
        masked_actions=masked,
        supported_actions=supported,
        cql_penalty_by_state=cql_penalty_by_state,
        mean_cql_penalty=mean_penalty,
        ood_queries=len(states) * len(actions) - sum(len(v) for v in supported.values()),
        expectile_tau=None,
        sample_count=len(items),
    )


def fit_iql_expectile(
    samples: Iterable[OfflineSample],
    config: CQLConfig | None = None,
    *,
    action_space: Sequence[str] | None = None,
    tau: float | None = None,
) -> ConservativeQTable:
    """Fit Implicit Q-Learning (IQL) via asymmetric expectile regression.

    Learns V(s) by minimizing L2^tau(Q(s, a) - V(s)) exclusively over
    in-distribution safe (s, a) pairs, and updates Q(s, a) toward
    r + gamma * (1 - done) * V(s') without ever querying OOD actions.
    """
    cfg = config or CQLConfig()
    expectile_tau = cfg.expectile_tau if tau is None else float(tau)
    if not math.isfinite(expectile_tau) or not (0.0 < expectile_tau < 1.0):
        raise ValueError("tau must be finite and strictly within (0, 1)")

    items, states, actions, masked, supported, safe_by_sa = _index_dataset(samples, action_space)

    # Only initialize Q for supported safe actions; masked & OOD actions are never queried
    q_table: dict[tuple[str, str], float] = {}
    for (s, a) in safe_by_sa:
        q_table[(s, a)] = cfg.initial_q
    for key in masked:
        q_table[key] = -math.inf

    v_table: dict[str, float] = {s: cfg.initial_q for s in states}
    ood_queries = 0  # Strictly zero by construction

    # Pre-group safe samples by state for expectile updates
    safe_samples_by_state: dict[str, list[OfflineSample]] = defaultdict(list)
    for (s, _a), sa_samples in safe_by_sa.items():
        safe_samples_by_state[s].extend(sa_samples)

    for _ in range(cfg.iterations):
        v_prev = dict(v_table)
        q_prev = dict(q_table)

        # 1. Q-update strictly on in-distribution safe (s, a) using V(s')
        for (s, a), sa_samples in safe_by_sa.items():
            target_sum = 0.0
            for sample in sa_samples:
                bootstrap = (
                    0.0
                    if sample.done or not sample.next_state_bin
                    else cfg.gamma * v_prev[sample.next_state_bin]
                )
                target_sum += sample.reward + bootstrap
            mean_target = target_sum / len(sa_samples)
            q_table[(s, a)] = q_prev[(s, a)] + cfg.learning_rate * (mean_target - q_prev[(s, a)])

        # 2. V-update via asymmetric expectile regression over in-distribution safe samples
        for s in states:
            s_samples = safe_samples_by_state.get(s)
            if not s_samples:
                continue
            grad_sum = 0.0
            for sample in s_samples:
                # Only queries in-distribution safe (s, a)
                residual = q_table[(s, sample.action_bin)] - v_prev[s]
                weight = expectile_tau if residual >= 0.0 else (1.0 - expectile_tau)
                grad_sum += weight * residual
            v_table[s] = v_prev[s] + cfg.learning_rate * (grad_sum / len(s_samples))

    # Ensure every masked pair remains permanently -inf
    for key in masked:
        q_table[key] = -math.inf

    return ConservativeQTable(
        algorithm="iql",
        states=states,
        actions=actions,
        q_values=q_table,
        v_values=v_table,
        masked_actions=masked,
        supported_actions=supported,
        cql_penalty_by_state={s: 0.0 for s in states},
        mean_cql_penalty=0.0,
        ood_queries=ood_queries,
        expectile_tau=expectile_tau,
        sample_count=len(items),
    )
