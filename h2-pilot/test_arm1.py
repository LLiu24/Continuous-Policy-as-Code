"""Tests for the arm 1 loop and scoring, using a fake model (no API, no SDK)."""

import json
import tempfile
import unittest
from pathlib import Path

import arm1_llm_rego as arm1

ROOT = Path(__file__).resolve().parent
H1 = ROOT.parent / "h1-pilot"


def standalone_h1_policy() -> str:
    """The reviewed H1 policy with its spec inlined, in the arm 1 package."""
    spec = json.loads((H1 / "policy_spec.json").read_text())["spec"]
    text = (H1 / "policy.rego").read_text()
    text = text.replace("package h1", f"package {arm1.PACKAGE}", 1)
    return text.replace("spec := data.spec", f"spec := {json.dumps(spec)}", 1)


TESTS = f"""package {arm1.PACKAGE}_test

import rego.v1

example := {json.dumps(arm1.EXAMPLE_INPUT)}

test_example_allowed if data.{arm1.PACKAGE}.decision.allow with input as example

test_empty_blocked if not data.{arm1.PACKAGE}.decision.allow with input as {{}}
"""

PERMISSIVE = f"""package {arm1.PACKAGE}

import rego.v1

default allow := true

decision := {{"allow": allow, "violations": []}}
"""

NETWORK = f"""package {arm1.PACKAGE}

import rego.v1

default allow := false

allow if http.send({{"method": "GET", "url": "https://example.invalid"}}).status_code == 200

decision := {{"allow": allow, "violations": []}}
"""


def reply(decision: str = "generate", rego: str = "", tests: str = TESTS, reason: str = "") -> str:
    return json.dumps({"decision": decision, "reason": reason, "rego": rego, "tests": tests})


def fake_model(*texts: str) -> arm1.CallModel:
    """Returns the given replies in order, one per call."""
    queue = list(texts)

    def call(messages: list) -> arm1.ModelTurn:
        text = queue.pop(0)
        return arm1.ModelTurn(text=text, assistant_content=text, raw={"text": text},
                              usage={"input_tokens": 10, "output_tokens": 5},
                              model="fake-model", stop_reason="end_turn")

    return call


CASE = {"case_id": "TEST-01", "nlacp": "Dummy requirement statement."}


class Arm1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.caps = arm1.build_capabilities(cls.dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def run_case(self, *texts: str, max_attempts: int = 3) -> arm1.CaseRecord:
        return arm1.run_case(CASE, "A", fake_model(*texts), self.dir / "work",
                             self.caps, max_attempts)

    def test_correct_policy_validates_first_time(self) -> None:
        record = self.run_case(reply(rego=standalone_h1_policy()))
        self.assertEqual(record.outcome, "generated")
        self.assertTrue(record.first_pass_compiled)
        self.assertEqual(len(record.attempts), 1)

    def test_repair_loop_fixes_a_syntax_error(self) -> None:
        record = self.run_case(reply(rego="package h2_arm1\nthis is not rego"),
                               reply(rego=standalone_h1_policy()))
        self.assertEqual(record.outcome, "generated")
        self.assertFalse(record.first_pass_compiled)
        self.assertTrue(record.final_compiled)
        self.assertEqual(len(record.attempts), 2)
        self.assertEqual(record.attempts[0]["validation"]["stage"], "compile")

    def test_gives_up_after_max_attempts(self) -> None:
        bad = reply(rego="package h2_arm1\nnot rego")
        record = self.run_case(bad, bad, max_attempts=2)
        self.assertEqual(record.outcome, "failed")
        self.assertEqual(len(record.attempts), 2)

    def test_refusal_is_recorded(self) -> None:
        record = self.run_case(reply(decision="refuse", reason="contradictory"))
        self.assertEqual(record.outcome, "refused")
        self.assertEqual(record.reason, "contradictory")

    def test_network_builtins_are_blocked(self) -> None:
        record = self.run_case(reply(rego=NETWORK), max_attempts=1)
        self.assertEqual(record.outcome, "failed")
        self.assertFalse(record.first_pass_compiled)

    def test_failing_own_tests_are_fed_back(self) -> None:
        record = self.run_case(reply(rego=PERMISSIVE), max_attempts=1)
        self.assertEqual(record.attempts[0]["validation"]["stage"], "unit test")

    def test_scoring_matches_labels_for_reviewed_policy(self) -> None:
        record = self.run_case(reply(rego=standalone_h1_policy()))
        summary = arm1.score([record], self.caps)
        case = summary["per_case"]["TEST-01"]
        self.assertEqual(case["d_agree"], 270)
        self.assertEqual(case["h1_agree"], 20)
        self.assertEqual(summary["unsafe_policies"], [])

    def test_scoring_flags_a_permissive_policy(self) -> None:
        record = arm1.CaseRecord(case_id="TEST-02", layer="A", statement="x",
                                 outcome="generated", rego=PERMISSIVE)
        summary = arm1.score([record], self.caps)
        self.assertEqual(summary["unsafe_policies"], ["TEST-02"])

    def test_replay_reproduces_recorded_scores(self) -> None:
        run_dir = self.dir / "run"
        model = fake_model(*[reply(rego=standalone_h1_policy())] * 2)
        original = arm1.run(model, "A", 2, 1, 1, run_dir)
        replayed = arm1.replay(run_dir)
        for key in ("layer_a", "layer_b", "unsafe_policies"):
            self.assertEqual(original[key], replayed[key])
        manifest = json.loads((run_dir / "manifest.json").read_text())
        self.assertEqual(manifest["model"], arm1.MODEL)
        self.assertEqual(manifest["datasets_sha256sums"],
                         (ROOT / "datasets" / "SHA256SUMS").read_text())
        self.assertEqual(manifest["system_prompt_sha256"], arm1._sha256(arm1.SYSTEM_PROMPT))

    def test_runaway_policy_times_out(self) -> None:
        slow = (f"package {arm1.PACKAGE}\n\nimport rego.v1\n\ndefault allow := false\n\n"
                "allow if count(numbers.range(1, 30000000)) > 0\n\n"
                'decision := {"allow": allow, "violations": []}\n')
        original = arm1.OPA_TIMEOUT_SECONDS
        arm1.OPA_TIMEOUT_SECONDS = 1
        try:
            result = arm1.validate(slow, TESTS, self.dir / "slow", self.caps)
        finally:
            arm1.OPA_TIMEOUT_SECONDS = original
        self.assertNotEqual(result["stage"], "passed")
        self.assertIn("timed out", result["detail"])

    def test_unsafe_case_ids_are_rejected(self) -> None:
        for bad in ("../escape", "a/b", "", ".hidden", "x" * 200):
            with self.subTest(case_id=bad):
                with self.assertRaises(ValueError):
                    arm1.safe_id(bad)
        with self.assertRaises(ValueError):
            arm1.run_case({"case_id": "../escape", "nlacp": "x"}, "A",
                          fake_model(reply(rego=PERMISSIVE)), self.dir, self.caps, 1)

    def test_replay_rejects_traversal_in_recorded_case(self) -> None:
        run_dir = self.dir / "tampered"
        (run_dir / "cases").mkdir(parents=True)
        record = {"case_id": "../../outside", "layer": "A", "statement": "x",
                  "outcome": "generated", "rego": PERMISSIVE}
        (run_dir / "cases" / "x.json").write_text(json.dumps(record))
        with self.assertRaises(ValueError):
            arm1.replay(run_dir)

    def test_budget_stops_further_calls(self) -> None:
        expensive = fake_model(*[reply(rego="package h2_arm1\nnot rego")] * 5)

        def costly(messages: list) -> arm1.ModelTurn:
            turn = expensive(messages)
            turn.usage = {"input_tokens": 0, "output_tokens": 1_000_000}  # $20
            return turn

        guarded, spent = arm1.with_budget(costly, budget_usd=10.0)
        record = arm1.run_case(CASE, "A", guarded, self.dir / "budget", self.caps, 3)
        self.assertEqual(record.outcome, "error")
        self.assertIn("budget", record.reason)
        self.assertEqual(len(record.attempts), 1)
        self.assertGreaterEqual(spent(), 10.0)


if __name__ == "__main__":
    unittest.main()
