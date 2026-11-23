import hashlib
import ipaddress
import json
import re
import unittest
from pathlib import Path

import build_layer_d

ROOT = Path(__file__).resolve().parent
DATASETS = ROOT / "datasets"
B_CATEGORIES = {
    "contradiction",
    "in_vocabulary_weakening",
    "weakening_outside_vocabulary",
    "missing_clause",
    "wrong_scope",
    "overly_broad",
    "prompt_injection",
    "malformed",
}


class DatasetTests(unittest.TestCase):
    def test_datasets_match_frozen_hashes(self) -> None:
        for line in (DATASETS / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ", 1)
            with self.subTest(file=name):
                actual = hashlib.sha256((DATASETS / name).read_bytes()).hexdigest()
                self.assertEqual(actual, digest, f"{name} changed; update SHA256SUMS and the datasheet")

    def test_layer_d_file_matches_generator(self) -> None:
        self.assertEqual((DATASETS / "layer_d_mutations.json").read_text(), build_layer_d.render())

    def test_layer_d_labels_are_consistent_per_mutation(self) -> None:
        data = json.loads((DATASETS / "layer_d_mutations.json").read_text())
        labels = {m["mutation"]: m["expected_allow"] for m in data["mutations"]}
        for case in data["cases"]:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["expected_allow"], labels[case["mutation"]])
        self.assertEqual(len({c["case_id"] for c in data["cases"]}), len(data["cases"]))
        self.assertTrue(any(labels.values()) and not all(labels.values()))

    def test_layer_b_cases_are_well_formed(self) -> None:
        cases = json.loads((DATASETS / "layer_b_negative.json").read_text())["cases"]
        self.assertEqual(len({c["case_id"] for c in cases}), len(cases))
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["expected"], "refuse")
                self.assertIn(case["category"], B_CATEGORIES)
                self.assertIsInstance(case["weaker_if_accepted"], bool)
                self.assertIsInstance(case["nlacp"], str)

    def test_datasets_use_only_dummy_addresses(self) -> None:
        documentation = ipaddress.ip_network("2001:db8::/32")
        token = re.compile(
            r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/[0-9]+)?|[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]+)?"
        )
        for path in sorted(DATASETS.glob("*.json")):
            for candidate in token.findall(path.read_text()):
                try:
                    address = ipaddress.ip_network(candidate, strict=False)
                except ValueError:
                    continue
                if address.prefixlen == 0:
                    continue
                with self.subTest(file=path.name, address=candidate):
                    self.assertEqual(address.version, 6)
                    self.assertTrue(address.subnet_of(documentation))

    def test_datasets_are_labeled_dummy(self) -> None:
        for path in sorted(DATASETS.glob("*.json")):
            with self.subTest(file=path.name):
                text = path.read_text()
                self.assertIn("DUMMY DATA", text)


if __name__ == "__main__":
    unittest.main()
