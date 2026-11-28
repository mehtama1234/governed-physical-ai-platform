"""Unit tests for multi-tenant RBAC and 3-way Separation-of-Duties engine."""

from __future__ import annotations

import unittest

from gpai.harness.streams.rbac_sod import (
    ChangeStatus,
    Principal,
    Role,
    SoDPolicyEngine,
    make_principal,
)


class TestRBACAndSoDPolicyEngine(unittest.TestCase):
    """Verify RBAC role checks, tenant isolation, and strict 3-way SoD."""

    def setUp(self) -> None:
        self.engine = SoDPolicyEngine()

        # Tenant Alpha principals
        self.alice_proposer = make_principal("alice", "tenant-alpha", [Role.PROPOSER])
        self.bob_approver = make_principal("bob", "tenant-alpha", [Role.APPROVER])
        self.carol_deployer = make_principal("carol", "tenant-alpha", [Role.DEPLOYER])
        self.dave_auditor = make_principal("dave", "tenant-alpha", [Role.AUDITOR])

        # Multi-role principals within Tenant Alpha (to test SoD despite broad RBAC)
        self.super_alpha = make_principal(
            "super-alpha",
            "tenant-alpha",
            [Role.PROPOSER, Role.APPROVER, Role.DEPLOYER, Role.AUDITOR],
        )
        self.dual_prop_dep = make_principal(
            "dual-pd", "tenant-alpha", [Role.PROPOSER, Role.DEPLOYER]
        )
        self.dual_app_dep = make_principal(
            "dual-ad", "tenant-alpha", [Role.APPROVER, Role.DEPLOYER]
        )

        # Tenant Beta principals (for cross-tenant isolation tests)
        self.eve_proposer = make_principal("eve", "tenant-beta", [Role.PROPOSER])
        self.frank_approver = make_principal("frank", "tenant-beta", [Role.APPROVER])
        self.grace_deployer = make_principal("grace", "tenant-beta", [Role.DEPLOYER])
        self.heidi_auditor = make_principal("heidi", "tenant-beta", [Role.AUDITOR])

    def test_valid_3_principal_same_tenant_workflow_succeeds(self) -> None:
        """Valid 3-way SoD workflow (propose -> approve -> deploy -> audit) succeeds."""
        req = self.engine.propose(
            self.alice_proposer, "chg-001", "Update torque safety envelope"
        )
        self.assertEqual(req.status, ChangeStatus.PROPOSED)
        self.assertEqual(req.proposer_id, "alice")
        self.assertIsNone(req.approver_id)
        self.assertIsNone(req.deployer_id)

        req = self.engine.approve(self.bob_approver, "chg-001")
        self.assertEqual(req.status, ChangeStatus.APPROVED)
        self.assertEqual(req.approver_id, "bob")

        req = self.engine.deploy(self.carol_deployer, "chg-001")
        self.assertEqual(req.status, ChangeStatus.DEPLOYED)
        self.assertEqual(req.deployer_id, "carol")
        self.assertEqual(req.distinct_actor_ids(), {"alice", "bob", "carol"})

        log = self.engine.audit(self.dave_auditor, "chg-001")
        self.assertEqual([entry.action for entry in log], ["PROPOSE", "APPROVE", "DEPLOY"])
        self.assertEqual([entry.actor_id for entry in log], ["alice", "bob", "carol"])

        # Stateless 3-way SoD verification also succeeds
        SoDPolicyEngine.verify_3way_sod(
            self.alice_proposer, self.bob_approver, self.carol_deployer
        )

    def test_self_approval_rejected_even_with_all_roles(self) -> None:
        """Proposer == Approver is rejected with PermissionError even if principal holds both roles."""
        self.engine.propose(self.super_alpha, "chg-self-app", "Self-approval attempt")

        with self.assertRaises(PermissionError):
            self.engine.approve(self.super_alpha, "chg-self-app")

        with self.assertRaises(PermissionError):
            self.engine.reject(self.super_alpha, "chg-self-app", reason="self-reject")

        with self.assertRaises(PermissionError):
            SoDPolicyEngine.verify_3way_sod(
                self.super_alpha, self.super_alpha, self.carol_deployer
            )

    def test_self_deployment_by_proposer_rejected(self) -> None:
        """Proposer == Deployer is rejected with PermissionError."""
        self.engine.propose(self.dual_prop_dep, "chg-prop-dep", "Proposer deploys own")
        self.engine.approve(self.bob_approver, "chg-prop-dep")

        with self.assertRaises(PermissionError):
            self.engine.deploy(self.dual_prop_dep, "chg-prop-dep")

        with self.assertRaises(PermissionError):
            SoDPolicyEngine.verify_3way_sod(
                self.dual_prop_dep, self.bob_approver, self.dual_prop_dep
            )

    def test_self_deployment_by_approver_rejected(self) -> None:
        """Approver == Deployer is rejected with PermissionError."""
        self.engine.propose(self.alice_proposer, "chg-app-dep", "Approver deploys")
        self.engine.approve(self.dual_app_dep, "chg-app-dep")

        with self.assertRaises(PermissionError):
            self.engine.deploy(self.dual_app_dep, "chg-app-dep")

        with self.assertRaises(PermissionError):
            SoDPolicyEngine.verify_3way_sod(
                self.alice_proposer, self.dual_app_dep, self.dual_app_dep
            )

    def test_cross_tenant_approval_deployment_and_audit_rejected(self) -> None:
        """Cross-tenant principals are rejected with PermissionError on every operation."""
        self.engine.propose(self.alice_proposer, "chg-alpha", "Alpha-only change")

        # Cross-tenant approval & rejection
        with self.assertRaises(PermissionError):
            self.engine.approve(self.frank_approver, "chg-alpha")
        with self.assertRaises(PermissionError):
            self.engine.reject(self.frank_approver, "chg-alpha")

        # Approve legitimately within Alpha, then try cross-tenant deploy
        self.engine.approve(self.bob_approver, "chg-alpha")
        with self.assertRaises(PermissionError):
            self.engine.deploy(self.grace_deployer, "chg-alpha")

        # Cross-tenant audit
        with self.assertRaises(PermissionError):
            self.engine.audit(self.heidi_auditor, "chg-alpha")

        # Tenant-scoped listing isolates tenants strictly
        self.engine.propose(self.eve_proposer, "chg-beta", "Beta-only change")
        alpha_reqs = self.engine.list_tenant_requests(self.dave_auditor)
        beta_reqs = self.engine.list_tenant_requests(self.heidi_auditor)
        self.assertEqual([r.request_id for r in alpha_reqs], ["chg-alpha"])
        self.assertEqual([r.request_id for r in beta_reqs], ["chg-beta"])

        # Stateless 3-way SoD rejects any cross-tenant participant
        with self.assertRaises(PermissionError):
            SoDPolicyEngine.verify_3way_sod(
                self.alice_proposer, self.frank_approver, self.carol_deployer
            )
        with self.assertRaises(PermissionError):
            SoDPolicyEngine.verify_3way_sod(
                self.alice_proposer, self.bob_approver, self.grace_deployer
            )

    def test_wrong_role_attempts_rejected_100_percent(self) -> None:
        """Every role-permission mismatch raises PermissionError."""
        # Non-proposers cannot propose
        for actor in (self.bob_approver, self.carol_deployer, self.dave_auditor):
            with self.subTest(action="propose", actor=actor.principal_id):
                with self.assertRaises(PermissionError):
                    self.engine.propose(actor, f"chg-bad-{actor.principal_id}", "nope")

        # Legitimate proposal for subsequent checks
        self.engine.propose(self.alice_proposer, "chg-roles", "Role check change")

        # Non-approvers cannot approve
        for actor in (self.alice_proposer, self.carol_deployer, self.dave_auditor):
            with self.subTest(action="approve", actor=actor.principal_id):
                with self.assertRaises(PermissionError):
                    self.engine.approve(actor, "chg-roles")

        # Approve legitimately
        self.engine.approve(self.bob_approver, "chg-roles")

        # Non-deployers cannot deploy
        for actor in (self.alice_proposer, self.bob_approver, self.dave_auditor):
            with self.subTest(action="deploy", actor=actor.principal_id):
                with self.assertRaises(PermissionError):
                    self.engine.deploy(actor, "chg-roles")

        # Non-auditors cannot audit or list tenant requests
        for actor in (self.alice_proposer, self.bob_approver, self.carol_deployer):
            with self.subTest(action="audit", actor=actor.principal_id):
                with self.assertRaises(PermissionError):
                    self.engine.audit(actor, "chg-roles")
                with self.assertRaises(PermissionError):
                    self.engine.list_tenant_requests(actor)

    def test_unapproved_and_rejected_deployment_blocked(self) -> None:
        """Deploying an unapproved or rejected request raises PermissionError."""
        self.engine.propose(self.alice_proposer, "chg-unapproved", "Not approved yet")
        with self.assertRaises(PermissionError):
            self.engine.deploy(self.carol_deployer, "chg-unapproved")

        self.engine.reject(self.bob_approver, "chg-unapproved", reason="unsafe")
        with self.assertRaises(PermissionError):
            self.engine.deploy(self.carol_deployer, "chg-unapproved")
        with self.assertRaises(PermissionError):
            self.engine.approve(self.bob_approver, "chg-unapproved")

    def test_exhaustive_sod_and_isolation_rejection_matrix(self) -> None:
        """Verify 100% rejection rate across 100% of invalid 3-way tuples."""
        principals = [
            self.alice_proposer,
            self.bob_approver,
            self.carol_deployer,
            self.dave_auditor,
            self.super_alpha,
            self.eve_proposer,
            self.frank_approver,
            self.grace_deployer,
        ]
        invalid_checked = 0
        valid_checked = 0
        for p in principals:
            for a in principals:
                for d in principals:
                    is_valid = (
                        p.has_role(Role.PROPOSER)
                        and a.has_role(Role.APPROVER)
                        and d.has_role(Role.DEPLOYER)
                        and len({p.tenant_id, a.tenant_id, d.tenant_id}) == 1
                        and len({p.principal_id, a.principal_id, d.principal_id}) == 3
                    )
                    if is_valid:
                        SoDPolicyEngine.verify_3way_sod(p, a, d)
                        valid_checked += 1
                    else:
                        with self.assertRaises(PermissionError):
                            SoDPolicyEngine.verify_3way_sod(p, a, d)
                        invalid_checked += 1

        self.assertGreater(valid_checked, 0)
        self.assertGreater(invalid_checked, 0)
        self.assertEqual(valid_checked + invalid_checked, len(principals) ** 3)

    def test_principal_validation(self) -> None:
        """Principal rejects blank IDs or tenant IDs with ValueError."""
        with self.assertRaises(ValueError):
            Principal("", "tenant-alpha", frozenset({Role.PROPOSER}))
        with self.assertRaises(ValueError):
            Principal("alice", "   ", frozenset({Role.PROPOSER}))


if __name__ == "__main__":
    unittest.main()
