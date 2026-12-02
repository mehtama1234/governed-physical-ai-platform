# ADR-028: Automated Goal Structuring Notation (GSN) Safety Case Generator

- **Status:** Accepted (`v9.0.0`)
- **Context:** Manual safety cases become stale the moment code or policies change. Safety cases must be generated programmatically and bound cryptographically to live verification evidence.
- **Decision:** Add `build_gsn_safety_case` (`src/gpai/release/gsn_safety_case.py`) producing a complete, orphan-free GSN graph spanning 6 industrial/AI standards (`Mission AJ`).
- **Consequences:** Every CI run verifies full requirement-to-evidence traceability automatically.
