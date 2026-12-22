// Native Go Zero-Dep Sensor-to-Actuator Chain-of-Custody & Pairwise CBF Verifier (GPAI v170.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every check and result path.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	cocViolationInvalidStageOrder      = "INVALID_STAGE_ORDER"
	cocViolationNonMonotonicSeq        = "NON_MONOTONIC_SEQ"
	cocViolationNonMonotonicTimestamp  = "NON_MONOTONIC_TIMESTAMP"
	cocViolationLatencyBudgetExceeded  = "LATENCY_BUDGET_EXCEEDED"
	cocViolationBrokenParentHash       = "BROKEN_PARENT_HASH"
	cocViolationPhysicalAuthForbidden  = "PHYSICAL_AUTH_FORBIDDEN"

	cbfViolationInsufficientAgents   = "INSUFFICIENT_AGENTS"
	cbfViolationNonFiniteState       = "NON_FINITE_STATE"
	cbfViolationSafetyRadiusBreached = "SAFETY_RADIUS_BREACHED"
	cbfViolationMarginViolated       = "CBF_MARGIN_VIOLATED"

	cocMaxLatencyBudgetMS int64 = 50
	cbfMinAgentCount      int   = 2
)

var expectedCoCStages = [4]string{
	"SENSOR_FRAME",
	"PERCEPTION_STATE",
	"PLANNER_INTENT",
	"SHIELD_VERDICT",
}

// CoCLinkRecord represents one stage link in the 4-stage sensor-to-actuator
// cryptographic chain-of-custody pipeline.
type CoCLinkRecord struct {
	Stage                       string `json:"stage"`
	Seq                         int    `json:"seq"`
	TimestampMS                 int64  `json:"timestamp_ms"`
	ParentHash                  string `json:"parent_hash"`
	PayloadHash                 string `json:"payload_hash"`
	PhysicalExecutionAuthorized bool   `json:"physical_execution_authorized"`
}

// AgentState2D represents a 2D agent position and velocity state for pairwise
// Control Barrier Function (CBF) safety verification.
type AgentState2D struct {
	AgentID string  `json:"agent_id"`
	X       float64 `json:"x"`
	Y       float64 `json:"y"`
	VX      float64 `json:"vx"`
	VY      float64 `json:"vy"`
}

// CoCCBFResult records the deterministic, fail-closed verification outcome
// for either a sensor-to-actuator CoC chain or a pairwise 2D CBF scenario.
// PhysicalExecutionAuthorized is unconditionally false.
type CoCCBFResult struct {
	SubjectID                   string   `json:"subject_id"`
	Approved                    bool     `json:"approved"`
	Violations                  []string `json:"violations"`
	DigestSHA256                string   `json:"digest_sha256"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func isFiniteCoCCBFFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func formatCoCCBFFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	default:
		if v == 0 {
			v = 0 // normalize -0.0 to 0.0
		}
		return strconv.FormatFloat(v, 'f', 6, 64)
	}
}

func sortedUniqueCoCCBFViolations(raw map[string]struct{}) []string {
	out := make([]string, 0, len(raw))
	for code := range raw {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}

func computeCoCDigest(chainID string, links []CoCLinkRecord, approved bool, violations []string) string {
	canonLinks := make([]map[string]any, len(links))
	for i, link := range links {
		canonLinks[i] = map[string]any{
			"stage":                         link.Stage,
			"seq":                           link.Seq,
			"timestamp_ms":                  link.TimestampMS,
			"parent_hash":                   link.ParentHash,
			"payload_hash":                  link.PayloadHash,
			"input_physical_auth_requested": link.PhysicalExecutionAuthorized,
			"physical_execution_authorized": false,
		}
	}
	payload := map[string]any{
		"kind":                          "sensor_actuator_coc",
		"chain_id":                      chainID,
		"links":                         canonLinks,
		"approved":                      approved,
		"violations":                    violations,
		"physical_execution_authorized": false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte("sensor_actuator_coc|" + chainID + "|physical_execution_authorized=false")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func computeCBFDigest(scenarioID string, agents []AgentState2D, safeRadius, alpha float64, approved bool, violations []string) string {
	canonAgents := make([]map[string]any, len(agents))
	for i, ag := range agents {
		canonAgents[i] = map[string]any{
			"agent_id":                      ag.AgentID,
			"x":                             formatCoCCBFFloat(ag.X),
			"y":                             formatCoCCBFFloat(ag.Y),
			"vx":                            formatCoCCBFFloat(ag.VX),
			"vy":                            formatCoCCBFFloat(ag.VY),
			"physical_execution_authorized": false,
		}
	}
	payload := map[string]any{
		"kind":                          "pairwise_cbf_2d",
		"scenario_id":                   scenarioID,
		"safe_radius":                   formatCoCCBFFloat(safeRadius),
		"alpha":                         formatCoCCBFFloat(alpha),
		"agents":                        canonAgents,
		"approved":                      approved,
		"violations":                    violations,
		"physical_execution_authorized": false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte("pairwise_cbf_2d|" + scenarioID + "|physical_execution_authorized=false")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// VerifySensorActuatorCoC verifies a 4-stage sensor-to-actuator chain-of-custody
// sequence: exact stage order (SENSOR_FRAME -> PERCEPTION_STATE -> PLANNER_INTENT
// -> SHIELD_VERDICT), strictly increasing sequence numbers, monotonic timestamps,
// <= 50 ms end-to-end latency budget, unbroken parent->payload hash links, and
// unconditional PhysicalExecutionAuthorized == false on every link and result.
func VerifySensorActuatorCoC(chainID string, links []CoCLinkRecord) CoCCBFResult {
	vset := make(map[string]struct{})

	if len(links) != len(expectedCoCStages) {
		vset[cocViolationInvalidStageOrder] = struct{}{}
	} else {
		for i, expectedStage := range expectedCoCStages {
			if links[i].Stage != expectedStage {
				vset[cocViolationInvalidStageOrder] = struct{}{}
				break
			}
		}
	}

	for i, link := range links {
		if link.PhysicalExecutionAuthorized {
			vset[cocViolationPhysicalAuthForbidden] = struct{}{}
		}
		if strings.TrimSpace(link.PayloadHash) == "" {
			vset[cocViolationBrokenParentHash] = struct{}{}
		}
		if i > 0 {
			prev := links[i-1]
			if link.Seq <= prev.Seq {
				vset[cocViolationNonMonotonicSeq] = struct{}{}
			}
			if link.TimestampMS < prev.TimestampMS {
				vset[cocViolationNonMonotonicTimestamp] = struct{}{}
			}
			if strings.TrimSpace(link.ParentHash) == "" || link.ParentHash != prev.PayloadHash {
				vset[cocViolationBrokenParentHash] = struct{}{}
			}
		}
	}

	if len(links) >= 2 {
		latencyMS := links[len(links)-1].TimestampMS - links[0].TimestampMS
		if latencyMS < 0 {
			vset[cocViolationNonMonotonicTimestamp] = struct{}{}
		} else if latencyMS > cocMaxLatencyBudgetMS {
			vset[cocViolationLatencyBudgetExceeded] = struct{}{}
		}
	}

	violations := sortedUniqueCoCCBFViolations(vset)
	approved := len(violations) == 0
	digest := computeCoCDigest(chainID, links, approved, violations)

	return CoCCBFResult{
		SubjectID:                   chainID,
		Approved:                    approved,
		Violations:                  violations,
		DigestSHA256:                digest,
		PhysicalExecutionAuthorized: false,
	}
}

// VerifyPairwiseCBF verifies pairwise 2D Control Barrier Function safety across
// all agent pairs: requires >= 2 agents, finite agent states and valid parameters
// (finite safeRadius > 0, finite alpha >= 0), barrier h = ||p_i - p_j||^2 - R^2 >= 0,
// and forward-invariance margin h_dot + alpha*h >= 0 where
// h_dot = 2 * ((p_i - p_j) . (v_i - v_j)).
// Unconditionally returns PhysicalExecutionAuthorized: false.
func VerifyPairwiseCBF(scenarioID string, agents []AgentState2D, safeRadius, alpha float64) CoCCBFResult {
	vset := make(map[string]struct{})

	if len(agents) < cbfMinAgentCount {
		vset[cbfViolationInsufficientAgents] = struct{}{}
	}

	paramsFinite := isFiniteCoCCBFFloat(safeRadius) && safeRadius > 0 &&
		isFiniteCoCCBFFloat(alpha) && alpha >= 0
	if !paramsFinite {
		vset[cbfViolationNonFiniteState] = struct{}{}
	}

	agentFinite := make([]bool, len(agents))
	for i, ag := range agents {
		ok := isFiniteCoCCBFFloat(ag.X) &&
			isFiniteCoCCBFFloat(ag.Y) &&
			isFiniteCoCCBFFloat(ag.VX) &&
			isFiniteCoCCBFFloat(ag.VY)
		agentFinite[i] = ok
		if !ok {
			vset[cbfViolationNonFiniteState] = struct{}{}
		}
	}

	if paramsFinite && len(agents) >= cbfMinAgentCount {
		rSq := safeRadius * safeRadius
		for i := 0; i < len(agents); i++ {
			if !agentFinite[i] {
				continue
			}
			for j := i + 1; j < len(agents); j++ {
				if !agentFinite[j] {
					continue
				}
				dx := agents[i].X - agents[j].X
				dy := agents[i].Y - agents[j].Y
				dvx := agents[i].VX - agents[j].VX
				dvy := agents[i].VY - agents[j].VY

				h := dx*dx + dy*dy - rSq
				hDot := 2.0 * (dx*dvx + dy*dvy)

				if !isFiniteCoCCBFFloat(h) || !isFiniteCoCCBFFloat(hDot) {
					vset[cbfViolationNonFiniteState] = struct{}{}
					continue
				}
				if h < 0 {
					vset[cbfViolationSafetyRadiusBreached] = struct{}{}
				}
				if hDot+alpha*h < 0 {
					vset[cbfViolationMarginViolated] = struct{}{}
				}
			}
		}
	}

	violations := sortedUniqueCoCCBFViolations(vset)
	approved := len(violations) == 0
	digest := computeCBFDigest(scenarioID, agents, safeRadius, alpha, approved, violations)

	return CoCCBFResult{
		SubjectID:                   scenarioID,
		Approved:                    approved,
		Violations:                  violations,
		DigestSHA256:                digest,
		PhysicalExecutionAuthorized: false,
	}
}
