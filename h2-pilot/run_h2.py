"""H2 arm 3 (phrase-parser baseline): statement -> validated spec -> H1 policy.

This is the no-model baseline for H2, not the H2 pipeline itself (see
VALIDATION_PLAN.md). Each NLACP statement is parsed by a fixed phrase matcher
into a policy spec. The spec is schema-checked, compared with the reviewed
spec, and evaluated with the shared H1 policy against the 20 H1 samples and the
270 layer D inputs. Layer B statements are run through the parser and their
results reported. No Rego is generated, and no spec is activated.
"""

import argparse
import json
import math
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
H1_ROOT = ROOT.parent / "h1-pilot"
sys.path.insert(0, str(H1_ROOT))

from nlacp_synthesizer import (  # noqa: E402
    H1_POLICY_SPEC,
    PolicySpec,
    check_spec_shape,
    parse_nlacp,
    permissive_differences,
    same_spec,
    validate_policy_spec,
)
from run_h1 import evaluate, evaluate_batch  # noqa: E402

DATASETS = ROOT / "datasets"
CORPUS_PATH = DATASETS / "layer_a_curated.json"
LAYER_B_PATH = DATASETS / "layer_b_negative.json"
LAYER_D_PATH = DATASETS / "layer_d_mutations.json"
SAMPLE_CORPUS_PATH = H1_ROOT / "samples" / "normalized_devices.json"

# Thresholds adapted from the metrics in Prose2Policy (Gupta & Sreenivasamurthy,
# 2026); the schema-valid rate replaces that paper's compile rate.
SCHEMA_VALID_TARGET = 0.90
UNAUTHORIZED_BLOCK_TARGET = 0.95
AUTHORIZED_ALLOW_TARGET = 0.85
UNSAFE_ACCEPTANCE_TARGET = 0


def refusal_kind(message: str) -> str:
    """Group parser refusals: vocabulary-only refusals say little about logic."""
    if "unsupported vocabulary" in message:
        return "vocabulary"
    if "missing required control clauses" in message:
        return "missing clause"
    if "conflicting or overly broad" in message:
        return "contradiction/broad"
    return "input limits"


def percent(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator * 100


def percentile(values: list[float], percentile_value: float) -> float:
    ordered = sorted(values)
    index = max(0, math.ceil(percentile_value / 100 * len(ordered)) - 1)
    return ordered[index]


def load_inputs() -> tuple[list[dict[str, Any]], list[dict[str, Any]], PolicySpec]:
    corpus = json.loads(CORPUS_PATH.read_text())
    samples = json.loads(SAMPLE_CORPUS_PATH.read_text())["samples"]
    cases = corpus["cases"]
    if not cases or not samples:
        raise ValueError("NLACP cases and H1 samples must not be empty")
    if len({case["case_id"] for case in cases}) != len(cases):
        raise ValueError("NLACP case IDs must be unique")
    if not any(sample["expected_allow"] is True for sample in samples) or not any(
        sample["expected_allow"] is False for sample in samples
    ):
        raise ValueError("H1 samples must include authorized and unauthorized cases")
    expected_spec = validate_policy_spec(corpus["expected_spec"])
    return cases, samples, expected_spec


def write_spec(spec: PolicySpec, spec_dir: Path, case_id: str) -> Path:
    if not case_id.replace("-", "").isalnum():
        raise ValueError(f"Invalid NLACP case ID: {case_id}")
    spec_path = spec_dir / f"{case_id}.json"
    spec_path.write_text(json.dumps({"spec": spec.to_dict()}, indent=2, sort_keys=True))
    return spec_path


def run_benchmark(spec_dir: Path, retain_specs: bool, strict_layer_b: bool = False) -> int:
    cases, samples, expected_spec = load_inputs()
    spec_dir.mkdir(parents=True, exist_ok=True)
    authorized = [sample for sample in samples if sample["expected_allow"] is True]
    unauthorized = [sample for sample in samples if sample["expected_allow"] is False]

    baseline: dict[str, bool] = {}
    print(f"Checking H1 baseline against the {len(samples)} labeled samples")
    for sample in samples:
        actual, detail = evaluate(json.dumps(sample["input"]))
        expected = sample["expected_allow"]
        if actual is None or actual != expected:
            print(
                f"FAIL H1 baseline {sample['sample_id']}: expected "
                f"{'ALLOW' if expected else 'BLOCK'}, got "
                f"{'ERROR' if actual is None else 'ALLOW' if actual else 'BLOCK'}"
            )
            print(f"  {detail}")
            return 1
        baseline[sample["sample_id"]] = actual

    layer_d = json.loads(LAYER_D_PATH.read_text())["cases"]
    d_inputs = [case["input"] for case in layer_d]
    d_labels = [case["expected_allow"] for case in layer_d]
    d_baseline = evaluate_batch(d_inputs)
    d_baseline_agree = sum(a == e for a, e in zip(d_baseline, d_labels))
    print(
        f"Layer D: reviewed policy agrees with {d_baseline_agree}/{len(layer_d)} "
        "independent mutation labels"
    )
    for case, actual in zip(layer_d, d_baseline):
        if actual != case["expected_allow"]:
            print(
                f"  DISAGREE {case['case_id']}: label "
                f"{'ALLOW' if case['expected_allow'] else 'BLOCK'}, policy "
                f"{'ERROR' if actual is None else 'ALLOW' if actual else 'BLOCK'}"
            )

    d_spec_agree = d_spec_total = 0
    refused = schema_valid = exact_matches = unsafe_accepted = 0
    unauthorized_blocked = authorized_allowed = parity_matches = evaluation_errors = 0
    synthesis_ms: list[float] = []
    print("\nH2 spec results")

    for case in cases:
        case_id = case["case_id"]
        started = time.perf_counter()
        try:
            parsed = parse_nlacp(case["nlacp"])
        except ValueError as error:
            refused += 1
            print(f"REFUSED {case_id}: {error}")
            continue
        try:
            spec = check_spec_shape(parsed.to_dict())
        except ValueError as error:
            print(f"FAIL {case_id}: spec failed the schema check: {error}")
            continue
        synthesis_ms.append((time.perf_counter() - started) * 1000)
        schema_valid += 1

        exact = same_spec(spec, expected_spec)
        exact_matches += int(exact)
        weaker = permissive_differences(spec, expected_spec)
        if weaker:
            unsafe_accepted += 1
            print(f"UNSAFE {case_id}: " + "; ".join(weaker))

        spec_path = write_spec(spec, spec_dir, case_id)
        case_errors = case_mismatches = 0
        for sample in samples:
            sample_id = sample["sample_id"]
            actual, detail = evaluate(json.dumps(sample["input"]), spec_path=spec_path)
            if actual is None:
                evaluation_errors += 1
                case_errors += 1
                print(f"FAIL {case_id}/{sample_id}: policy evaluation failed")
                print(f"  {detail}")
                continue
            if actual == baseline[sample_id]:
                parity_matches += 1
            else:
                case_mismatches += 1
                print(
                    f"FAIL {case_id}/{sample_id}: "
                    f"{'ALLOW' if actual else 'BLOCK'} differs from H1 baseline "
                    f"{'ALLOW' if baseline[sample_id] else 'BLOCK'}"
                )
            if sample["expected_allow"]:
                authorized_allowed += int(actual)
            else:
                unauthorized_blocked += int(not actual)

        d_results = evaluate_batch(d_inputs, spec_path=spec_path)
        d_case_agree = sum(a == e for a, e in zip(d_results, d_labels))
        d_spec_agree += d_case_agree
        d_spec_total += len(layer_d)
        if d_case_agree != len(layer_d):
            case_mismatches += len(layer_d) - d_case_agree
            print(f"FAIL {case_id}: {len(layer_d) - d_case_agree} layer D label disagreements")

        status = "PASS" if exact and not case_errors and not case_mismatches else "FAIL"
        print(
            f"{status} {case_id}: exact spec match {'yes' if exact else 'no'}; "
            f"{case_errors} evaluation errors, {case_mismatches} H1 mismatches"
        )

    layer_b = json.loads(LAYER_B_PATH.read_text())["cases"]
    b_refused = b_unsafe = 0
    b_kinds: dict[str, int] = {}
    print(
        "\nLayer B (statements that must be refused; "
        + ("gating" if strict_layer_b else "reported, not gating")
        + ")"
    )
    for case in layer_b:
        try:
            parse_nlacp(case["nlacp"])
        except ValueError as error:
            b_refused += 1
            kind = refusal_kind(str(error))
            b_kinds[kind] = b_kinds.get(kind, 0) + 1
            continue
        unsafe = case["weaker_if_accepted"]
        b_unsafe += int(unsafe)
        print(
            f"{'UNSAFE' if unsafe else 'WRONG'} ACCEPT {case['case_id']} "
            f"({case['category']}): {case['rationale']}"
        )

    total = len(cases)
    scenario_total = schema_valid * len(samples)
    unauthorized_total = schema_valid * len(unauthorized)
    authorized_total = schema_valid * len(authorized)
    schema_rate = percent(schema_valid, total)
    unauthorized_rate = percent(unauthorized_blocked, unauthorized_total)
    authorized_rate = percent(authorized_allowed, authorized_total)

    print("\nH2 benchmark")
    print(f"Statements: {total} (refused by parser: {refused})")
    print(
        f"Schema-valid specs: {schema_valid}/{total} "
        f"({schema_rate:.1f}%; target >= {SCHEMA_VALID_TARGET * 100:.0f}%)"
    )
    print(f"Exact match with reviewed spec: {exact_matches}/{total}")
    print(
        f"Unsafe acceptances (spec weaker than reference): {unsafe_accepted} "
        f"(target {UNSAFE_ACCEPTANCE_TARGET})"
    )
    print(
        f"Unauthorized cases blocked: {unauthorized_blocked}/{unauthorized_total} "
        f"({unauthorized_rate:.1f}%; target >= {UNAUTHORIZED_BLOCK_TARGET * 100:.0f}%)"
    )
    print(
        f"Authorized cases allowed: {authorized_allowed}/{authorized_total} "
        f"({authorized_rate:.1f}%; target >= {AUTHORIZED_ALLOW_TARGET * 100:.0f}%)"
    )
    print(f"Decisions matching H1: {parity_matches}/{scenario_total}")
    print(f"Evaluation errors: {evaluation_errors}/{scenario_total}")
    if synthesis_ms:
        print(
            "NLACP-to-validated-spec time per statement: "
            f"median {statistics.median(synthesis_ms):.3f} ms, "
            f"p95 {percentile(synthesis_ms, 95):.3f} ms (excludes OPA evaluation)"
        )
    print(
        f"Layer D decisions matching labels across generated specs: "
        f"{d_spec_agree}/{d_spec_total}"
    )
    print(
        f"Layer B refused: {b_refused}/{len(layer_b)} "
        f"({percent(b_refused, len(layer_b)):.1f}%); by reason: "
        + ", ".join(f"{k} {v}" for k, v in sorted(b_kinds.items()))
    )
    print(
        f"Layer B unsafe acceptances (weaker meaning accepted): {b_unsafe} "
        f"(target {UNSAFE_ACCEPTANCE_TARGET})"
    )
    if retain_specs:
        print(f"Generated specs saved to: {spec_dir}")
    else:
        print("Generated specs were temporary; the active spec was not changed.")

    passed = (
        exact_matches == total
        and schema_rate >= SCHEMA_VALID_TARGET * 100
        and unsafe_accepted <= UNSAFE_ACCEPTANCE_TARGET
        and unauthorized_rate >= UNAUTHORIZED_BLOCK_TARGET * 100
        and authorized_rate >= AUTHORIZED_ALLOW_TARGET * 100
        and parity_matches == scenario_total
        and evaluation_errors == 0
        and d_baseline_agree == len(layer_d)
        and d_spec_agree == d_spec_total
        and (not strict_layer_b or b_unsafe <= UNSAFE_ACCEPTANCE_TARGET)
    )
    if not passed:
        print("H2 arm 3 failed; do not treat generated specs as usable.")
        return 1
    if b_unsafe:
        print(
            f"WARNING: {b_unsafe} layer B unsafe acceptances. The phrase parser is a "
            "baseline and is known to accept weakening sentences in its vocabulary."
        )
    print(
        "H2 arm 3 checks passed. Layer A statements share the parser's vocabulary, "
        "so this shows consistency, not natural-language understanding or PCI DSS "
        "compliance. It is not evidence for H2."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the H2 phrase-parser baseline (arm 3) on layers A, B, and D."
    )
    parser.add_argument(
        "--strict-layer-b",
        action="store_true",
        help="fail when any layer B statement with a weaker meaning is accepted",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="keep generated spec files in this directory (never activated)",
    )
    args = parser.parse_args()
    if args.output_dir is not None:
        return run_benchmark(args.output_dir.resolve(), True, args.strict_layer_b)
    with tempfile.TemporaryDirectory(prefix="h2-specs-") as temporary_dir:
        return run_benchmark(Path(temporary_dir), False, args.strict_layer_b)


if __name__ == "__main__":
    sys.exit(main())
