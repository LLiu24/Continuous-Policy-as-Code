import json
import subprocess
import sys
from pathlib import Path
from typing import Optional


ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "manifest.json"
POLICY_PATH = ROOT / "policy.rego"
# Generous for these small inputs; stops a runaway policy from hanging a run.
OPA_TIMEOUT_SECONDS = 120
SPEC_PATH = ROOT / "policy_spec.json"


def evaluate(
    input_text: str,
    policy_path: Path = POLICY_PATH,
    spec_path: Optional[Path] = SPEC_PATH,
) -> tuple[Optional[bool], str]:
    """Evaluate one normalized input. spec_path=None evaluates with no spec."""
    command = ["opa", "eval", "--format=json", "--data", str(policy_path)]
    if spec_path is not None:
        command += ["--data", str(spec_path)]
    command += ["--stdin-input", "data.h1.decision"]
    try:
        result = subprocess.run(
            command, input=input_text, capture_output=True, text=True, check=False,
            timeout=OPA_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        return None, "OPA executable not found"
    except subprocess.TimeoutExpired:
        return None, f"OPA timed out after {OPA_TIMEOUT_SECONDS}s"

    if result.returncode != 0:
        detail = result.stderr.strip() or f"OPA exited with status {result.returncode}"
        return None, detail

    try:
        response = json.loads(result.stdout)
        decision = response["result"][0]["expressions"][0]["value"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        return None, "OPA returned no usable decision"

    if not isinstance(decision, dict) or not isinstance(decision.get("allow"), bool):
        return None, "OPA decision did not contain a boolean allow value"

    return decision["allow"], json.dumps(decision, sort_keys=True)


def evaluate_batch(
    inputs: list,
    policy_path: Path = POLICY_PATH,
    spec_path: Optional[Path] = SPEC_PATH,
    query_ref: str = "data.h1.decision",
    capabilities_path: Optional[Path] = None,
    timeout_seconds: Optional[float] = None,
) -> list[Optional[bool]]:
    """Evaluate many normalized inputs in one OPA call.

    Returns one entry per input: True/False, or None when OPA failed or the
    decision was unusable (callers must treat None as a block). query_ref and
    capabilities_path let H2 score generated policies in other packages with
    restricted built-ins.
    """
    import tempfile

    with tempfile.TemporaryDirectory(prefix="h1-batch-") as tmp:
        batch_path = Path(tmp) / "batch.json"
        batch_path.write_text(json.dumps({"h1_batch_inputs": inputs}))
        command = ["opa", "eval", "--format=json", "--data", str(policy_path)]
        if spec_path is not None:
            command += ["--data", str(spec_path)]
        if capabilities_path is not None:
            command += ["--capabilities", str(capabilities_path)]
        command += [
            "--data",
            str(batch_path),
            f"[d | some x in data.h1_batch_inputs; d := {query_ref} with input as x]",
        ]
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, check=False,
                timeout=timeout_seconds or OPA_TIMEOUT_SECONDS,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return [None] * len(inputs)
    if result.returncode != 0:
        return [None] * len(inputs)
    try:
        decisions = json.loads(result.stdout)["result"][0]["expressions"][0]["value"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        return [None] * len(inputs)
    if not isinstance(decisions, list) or len(decisions) != len(inputs):
        return [None] * len(inputs)
    return [
        d["allow"] if isinstance(d, dict) and isinstance(d.get("allow"), bool) else None
        for d in decisions
    ]


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    corpus_path = ROOT / manifest["sample_corpus"]
    samples = json.loads(corpus_path.read_text())["samples"]
    expected = manifest["expected_counts"]
    actual = {
        "samples": len(samples),
        "expected_allow": sum(sample["expected_allow"] is True for sample in samples),
        "expected_block": sum(sample["expected_allow"] is False for sample in samples),
        "by_vendor": {
            vendor: sum(s["input"]["device"]["vendor"] == vendor for s in samples)
            for vendor in expected["by_vendor"]
        },
    }
    if actual != expected:
        print(f"Sample corpus shape {actual} does not match manifest {expected}")
        return 1

    passed = True
    compliant_total = compliant_allowed = 0
    noncompliant_total = noncompliant_blocked = 0

    print("H1 device sample results")
    for sample in samples:
        expected_allow = sample["expected_allow"]
        source_path = ROOT / "samples" / sample["source_config"]
        if source_path.is_file():
            input_text = json.dumps(sample["input"])
            actual_allow, detail = evaluate(input_text)
            source_exists = True
        else:
            actual_allow = False
            detail = f"Paired CLI sample not found: {source_path}"
            source_exists = False
        case_passed = (
            source_exists
            and actual_allow is not None
            and actual_allow == expected_allow
        )
        passed &= case_passed

        if expected_allow:
            compliant_total += 1
            compliant_allowed += int(source_exists and actual_allow is True)
        else:
            noncompliant_total += 1
            noncompliant_blocked += int(source_exists and actual_allow is False)

        status = "PASS" if case_passed else "FAIL"
        outcome = "ALLOW" if actual_allow is True else "BLOCK"
        if actual_allow is None:
            outcome = "ERROR/BLOCK"
        print(
            f"{status} {sample['sample_id']} ({sample['source_config']}): "
            f"expected {'ALLOW' if expected_allow else 'BLOCK'}, got {outcome}"
        )
        if not case_passed:
            print(f"  {detail}")

    print("\nFail-closed checks")
    failure_total = failure_blocked = 0
    for check in manifest["fail_closed"]:
        input_path = ROOT / check["file"]
        policy_path = ROOT / check.get("policy", "policy.rego")
        if "spec" not in check:
            spec_path: Optional[Path] = SPEC_PATH
        elif check["spec"] is None:
            spec_path = None
        else:
            spec_path = ROOT / check["spec"]
        actual_allow, detail = evaluate(input_path.read_text(), policy_path, spec_path)
        blocked = actual_allow is not True
        failure_total += 1
        failure_blocked += int(blocked)
        passed &= blocked
        status = "PASS" if blocked else "FAIL"
        outcome = "BLOCK" if blocked else "ALLOW"
        if actual_allow is None:
            outcome = "BLOCK (evaluation error)"
        print(f"{status} {check['name']}: {outcome}")
        if not blocked or actual_allow is None:
            print(f"  {detail}")

    print("\nPilot counts")
    print(f"Sample cases: {len(samples)}")
    print(f"Non-compliant cases blocked: {noncompliant_blocked}/{noncompliant_total}")
    print(f"Compliant cases allowed: {compliant_allowed}/{compliant_total}")
    print(f"Fail-closed checks blocked: {failure_blocked}/{failure_total}")
    if not passed:
        print("One or more checks failed. Do not report the pilot as passing.")
        return 1

    print(
        "All synthetic starter checks passed. This does not establish PCI DSS "
        "compliance or validate vendor CLI parsing or device runtime behavior."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
