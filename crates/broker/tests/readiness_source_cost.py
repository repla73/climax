"""Cheap source-shape guards, not Rust execution or host CPU qualification.

Run with Python 3. No build, host connection, network or nonstandard packages.
The counted 1/10-owner envelopes describe policy work in the readiness path;
they do not measure the remaining live custody checks or aggregate host CPU.
"""
import json
from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parents[1] / "src"
READINESS = (SRC / "production_readiness.rs").read_text()
PRODUCTION = (SRC / "production_model1.rs").read_text()
ONLINE = (SRC / "online.rs").read_text()
BACKGROUND = (SRC / "production_model1_v2.rs").read_text()
HOST_ADMIN = (SRC / "host_admin.rs").read_text()


def body(source, name):
    start = source.index("fn " + name + "(")
    opening = source.index("{", start)
    depth = 1
    for offset in range(opening + 1, len(source)):
        depth += (source[offset] == "{") - (source[offset] == "}")
        if depth == 0:
            return source[opening + 1:offset]
    raise AssertionError(f"Unclosed function: {name}")


class ReadinessSourceCost(unittest.TestCase):
    def test_observation_does_not_reconstruct_or_compare_policy(self):
        observe = body(READINESS, "observation")
        for prohibited in (
            "Policy::new", "online::policy", "refresh_facts", "snapshot",
            "ipc::decode", "serde_json::from_value", "raw_digest", "canonical(",
            'self.value[', "ack.policy",
        ):
            self.assertNotIn(prohibited, observe)
        self.assertIn("facts.ready.clone()?", observe)
        self.assertIn("!self.application_pending", observe)
        self.assertIn("!self.invalidated", observe)
        self.assertIn("need(observation_current", observe)

    def test_current_runtime_fence_worker_and_age_are_still_live(self):
        observe = body(PRODUCTION, "readiness_observation")
        for required in (
            "policy_server.check()?", "fence.require_admission()?",
            'runtime.check_readiness(&["broker.history/1", "broker.native-policy/1"])',
            "at.elapsed()", "Duration::from_secs(5)", "retained.observation(",
        ):
            self.assertIn(required, observe)
        self.assertNotIn("snapshot", observe)
        self.assertNotIn("acknowledged", observe)

    def test_changed_state_owner_alone_builds_facts(self):
        refresh = body(READINESS, "refresh_facts")
        gate = refresh.index("facts.key == key && facts.acknowledged.as_ref() == acknowledgement")
        verify = refresh.index("crate::online::policy(&self.value)?")
        self.assertLess(gate, verify)
        self.assertIn("return;", refresh[gate:verify])
        self.assertIn('self.value["selected"]["policy"] == json!(ack.policy)', refresh)
        key = body(READINESS, "from_retained")
        for required in ('owner.clone()', 'policy["revision"]', '"authority_generation"',
                         '"control_revision"', '"policy_digest"', '"trust"', '"quarantine"', '"signed"'):
            self.assertIn(required, key)
        for prohibited in ("raw_digest", "canonical(", "evidence_owners", 'selected["policy"]'):
            self.assertNotIn(prohibited, key)
        self.assertIn("if self.invalidated && !self.application_pending", body(READINESS, "observed"))

    def test_all_production_publications_use_the_retained_owner(self):
        run = body(PRODUCTION, "run")
        self.assertIn("SelectedPolicy::new(", run)
        self.assertEqual(run.count(".publish("), 6)
        self.assertNotIn("*selected.lock()", run)
        self.assertIn('.invalidate();\n                policy_observed = None;', run)
        self.assertIn('.observed(acknowledged.as_ref())', run)
        # Current cadence is preserved. This is not a slower-poll workaround.
        self.assertEqual(run.count("Duration::from_millis(500)"), 2)

    def test_background_application_closes_diagnostic_gate_before_commit(self):
        for source, function, apply in (
            (PRODUCTION, "refresh_applied", "b.apply_native_policy("),
            (BACKGROUND, "poll_online", "broker.apply_native_policy("),
        ):
            application = body(source, function)
            self.assertLess(application.index(".begin_application()"), application.index(apply))

    def test_effect_verification_only_deduplicates_within_its_scope(self):
        policy = body(ONLINE, "policy")
        self.assertEqual(policy.count("verified_selected_policy(p)?"), 1)
        self.assertNotIn("Policy::new", policy)
        self.assertEqual(body(ONLINE, "verified_selected_policy").count("Policy::new"), 1)
        self.assertIn("let policy = policy(p)?;", body(ONLINE, "evidence"))
        self.assertNotIn("SelectedPolicy", ONLINE)
        self.assertNotIn("VerifiedDiagnosticFacts", ONLINE)
        apply = body(ONLINE, "apply_native_policy")
        self.assertIn("let verified_policy=verified_selected_policy(p)?;", apply)
        self.assertNotIn("az::Policy::new", apply)

    def test_test_counters_are_excluded_from_production(self):
        self.assertIn("#[cfg(test)]\n    fact_builds:", READINESS)
        self.assertIn("#[cfg(test)]\n    full_acknowledgement_comparisons:", READINESS)
        self.assertIn("#[cfg(test)]\nstd::thread_local!", ONLINE)

    def test_reuse_is_bound_to_the_protected_security_revision_contract(self):
        successor = body(HOST_ADMIN, "successor")
        self.assertIn('security_next == security_old || num(&next["revision"])? > num(&old["revision"])?', successor)
        self.assertIn('for k in ["evidence_owners", "results", "last_now_ms"]', successor)
        for protected in ("trust", "selected", "quarantine"):
            self.assertNotIn(f'.remove("{protected}")', successor)
        self.assertIn("snapshot: &DomainState", READINESS)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ReadinessSourceCost)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.wasSuccessful():
        print(json.dumps({
            "kind": "static_readiness_call_shape_only",
            "rust_tests_executed": False,
            "host_cpu_measured": False,
            "envelopes": [
                {"owners": owners, "unchanged_queries": 1000 * owners,
                 "baseline_policy_constructions": 2000 * owners,
                 "candidate_policy_constructions": 0,
                 "baseline_full_ack_policy_comparisons": 1000 * owners,
                 "candidate_full_ack_policy_comparisons": 0}
                for owners in (1, 10)
            ],
        }, indent=2))
    raise SystemExit(not result.wasSuccessful())
