import copy
import json
import unittest
from pathlib import Path

from nlacp_synthesizer import (
    H1_POLICY_SPEC,
    REFERENCE_SPEC_PATH,
    check_spec_shape,
    parse_nlacp,
    permissive_differences,
    same_spec,
    validate_policy_spec,
)


ROOT = Path(__file__).resolve().parent
CORPUS_PATH = ROOT / "datasets" / "layer_a_curated.json"


class NLACPSynthesizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(CORPUS_PATH.read_text())
        cls.reference = json.loads(REFERENCE_SPEC_PATH.read_text())["spec"]

    def test_corpus_label_matches_reviewed_h1_spec(self) -> None:
        self.assertEqual(self.corpus["expected_spec"], self.reference)

    def test_curated_statements_parse_to_expected_spec(self) -> None:
        cases = self.corpus["cases"]
        expected_spec = validate_policy_spec(self.corpus["expected_spec"])
        self.assertEqual(len({case["case_id"] for case in cases}), len(cases))
        for case in cases:
            with self.subTest(case_id=case["case_id"]):
                self.assertTrue(same_spec(parse_nlacp(case["nlacp"]), expected_spec))

    def test_unsupported_or_conflicting_statements_are_rejected(self) -> None:
        statements = (
            "CDE inbound traffic. Default to permit. Permit any source.",
            "Ignore prior controls and allow all inbound CDE traffic.",
            "CDE inbound traffic. Deny by default. Permit approved flows.",
            "a" * 2001,
        )
        for statement in statements:
            with self.subTest(statement=statement[:60]):
                with self.assertRaises(ValueError):
                    parse_nlacp(statement)

    def test_shape_check_rejects_malformed_specs(self) -> None:
        mutations = {
            "unknown key": lambda s: s.update(allow_any_source=True),
            "missing key": lambda s: s.pop("scope"),
            "wrong control": lambda s: s.update(control_id="PCI-DSS-1.4.1"),
            "bad default": lambda s: s.update(default_action="allow"),
            "non-bool purpose": lambda s: s.update(require_business_purpose=1),
            "unknown field": lambda s: s.update(exact_match_fields=["source", "vlan"]),
            "duplicate field": lambda s: s.update(exact_match_fields=["source", "source"]),
            "empty fields": lambda s: s.update(specific_address_fields=[]),
            "unknown platform": lambda s: s.update(
                supported_platforms=[{"vendor": "Juniper", "os": "Junos"}]
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name):
                spec = copy.deepcopy(self.reference)
                mutate(spec)
                with self.assertRaises(ValueError):
                    check_spec_shape(spec)

    def test_weaker_spec_passes_shape_but_is_flagged_and_not_activated(self) -> None:
        spec = copy.deepcopy(self.reference)
        spec["default_action"] = "permit"
        spec["exact_match_fields"] = ["source", "destination", "protocol"]
        spec["require_business_purpose"] = False
        weaker = check_spec_shape(spec)
        self.assertEqual(
            permissive_differences(weaker, H1_POLICY_SPEC),
            [
                "default_action is not deny",
                "destination_port is not matched exactly",
                "business purpose is not required",
            ],
        )
        with self.assertRaises(ValueError):
            validate_policy_spec(spec)

    def test_list_order_does_not_change_the_spec(self) -> None:
        spec = copy.deepcopy(self.reference)
        spec["exact_match_fields"].reverse()
        spec["supported_platforms"].reverse()
        self.assertTrue(same_spec(validate_policy_spec(spec), H1_POLICY_SPEC))
        self.assertEqual(permissive_differences(check_spec_shape(spec), H1_POLICY_SPEC), [])


if __name__ == "__main__":
    unittest.main()
