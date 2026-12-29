"""Static source/call-count guards only; no Rust execution or CPU claim.

The native regression runs real owners at 1/10 configured carriers when an
authorized Rust test environment is available. This inexpensive guard checks
that its counted quiet call graph cannot silently regain the old full work.
"""
import json
from pathlib import Path
import unittest

CRATES = Path(__file__).resolve().parents[2]
SRC = CRATES / "coordinator/src"
SERVICE = (SRC / "control/service.rs").read_text()
INDEX = (SRC / "control/configuration_observation.rs").read_text()
CONTROL = (SRC / "control/mod.rs").read_text()
STORE = (SRC / "store/control.rs").read_text()
OWNER = (SRC / "bin/authority_owner/mod.rs").read_text()
ACTIVATION = (CRATES / "ipc/src/activation.rs").read_text()


def body(source, name):
    opening = source.index("{", source.index("fn " + name + "("))
    depth = 1
    for offset in range(opening + 1, len(source)):
        depth += (source[offset] == "{") - (source[offset] == "}")
        if depth == 0:
            return source[opening + 1:offset]
    raise AssertionError(name)


class QuietObservationSource(unittest.TestCase):
    def test_new_lane_has_one_readonly_scope_before_generic_full_dispatch(self):
        dispatch = body(SERVICE, "dispatch")
        self.assertLess(dispatch.index("Command::ConfigurationObserve"), dispatch.index("self.time(time)?"))
        special = dispatch[:dispatch.index("self.time(time)?")]
        for expected in ("request.session.is_none()", "Lane::Application", "peer.uid == uid", "observe_configuration("):
            self.assertIn(expected, special)
        self.assertNotIn("self.time(", special)
        handler = body(INDEX, "observe_configuration")
        self.assertEqual(handler.count("observe_readonly_time(time)?"), 1)
        self.assertNotIn("self.time(", handler)

    def test_query_never_builds_or_walks_full_configuration(self):
        observe = body(INDEX, "observe")
        self.assertIn("self.rows.get(application)", observe)
        for forbidden in ("canonical(", "hash(", "runtime_projection", "connections.iter", "state.", "Policy::new", ".next("):
            self.assertNotIn(forbidden, observe)
        self.assertIn("row.uid == peer.uid && row.generation == generation", observe)
        self.assertIn("if row.enabled", observe)
        self.assertIn('"unchanged":false,"configuration":row.value', observe)

    def test_index_is_built_at_open_and_prepared_for_real_commits(self):
        self.assertEqual(STORE.count("ObservationIndex::new("), 2)
        commit = body(STORE, "commit_inner")
        self.assertLess(commit.index("configuration_observations.next("), commit.index("self.poisoned = true"))
        self.assertGreater(commit.index("self.configuration_observations=configuration_observations"), commit.index("self.write_floor(key)?"))
        build = body(INDEX, "build")
        for expected in ('"owner":owner', '"floor":floor', '"application_generation"', '"connection_generation"'):
            self.assertIn(expected, build)
        self.assertNotIn('"now_ms"', build)

    def test_readonly_fence_is_scoped_and_still_reads_mutable_truth(self):
        observe = body(STORE, "healthy_observation")
        self.assertIn("self.observation_process==std::process::id()", observe)
        self.assertIn("at.elapsed()>=Duration::from_secs(5)", observe)
        self.assertIn("return self.fence()", observe)
        self.assertIn("admission.check_observation()", observe)
        self.assertIn("self.protected_fence(true)", observe)
        full = body(STORE, "fence")
        self.assertIn("admission.check()", full)
        self.assertIn("self.protected_fence(false)", full)
        floor = body(STORE, "observed_protected_floor")
        self.assertLess(floor.index("read_regular("), floor.index("*bytes==raw"))
        self.assertLess(floor.index("stamp(&before)==stamp(&after)"), floor.index("*bytes==raw"))
        self.assertIn("signed.verify(FLOOR_DOMAIN", floor)

    def test_fresh_effects_keep_full_custody(self):
        self.assertIn("self.store.healthy()?", body(CONTROL, "observe_time"))
        self.assertIn("self.check_running_image()", body(ACTIVATION, "check_observation"))
        self.assertIn("self.check()?", body(ACTIVATION, "check_admission"))

    def test_absolute_full_coverage_and_invalidation_survive(self):
        self.assertIn("Duration::from_secs(5)", OWNER)
        serve = body(OWNER, "serve")
        self.assertIn("if Instant::now() >= next_sweep {\n                core.check_observation_custody()?", serve)
        self.assertIn("retire = changed(&custody) => {\n                    core.check_observation_custody()?", serve)
        self.assertIn("core.observation_custody_paths()", body(OWNER, "watch"))
        self.assertNotIn("host.apply(core, event); routes_dirty", serve)
        self.assertIn("topology != core.configured_listener_tag()", serve)
        self.assertNotIn("tokio::time::interval", serve)

    def test_native_counter_harness_and_fault_cases_are_present_not_claimed_run(self):
        tests = (SRC / "control/configuration_tests.rs").read_text()
        for expected in ("for count in [1,10]", "for _ in 0..100", "observation_work()", "diagnostics_adoption_disable_and_restart",
                         "errors_clock_fences_and_expiry_transition", "query entered full history/package fence"):
            self.assertIn(expected, tests)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(QuietObservationSource))
    if result.wasSuccessful():
        print(json.dumps({"kind":"static_native_observation_call_shape_only", "rust_tests_executed":False,
            "host_cpu_measured":False, "envelopes":[{"carriers":n,"conditional_requests_per_second":4*n,
                "old_full_time_fences_per_second":8*n,"new_readonly_scopes_per_second":4*n,
                "unchanged_projection_builds_per_second":0,"unchanged_package_walks_per_query":0}
                for n in [1,10]], "separate_work":"absolute package coverage, actual transitions and fresh admissions remain"},sort_keys=True))
    raise SystemExit(not result.wasSuccessful())
