import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "manifest.json"
POLICY = ROOT / "policy.rego"


def evaluate(input_path: Path, policy_path: Path) -> tuple[bool, str]:
    command = [
        "opa",
        "eval",
        "--format=json",
        "--data",
        str(policy_path),
        "--input",
        str(input_path),
        "data.h1.decision",
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return False, "OPA executable not found"

    if result.returncode != 0:
        detail = result.stderr.strip() or f"OPA exited with status {result.returncode}"
        return False, detail

    try:
        response = json.loads(result.stdout)
        decision = response["result"][0]["expressions"][0]["value"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        return False, "OPA returned no usable decision"

    if not isinstance(decision, dict) or not isinstance(decision.get("allow"), bool):
        return False, "OPA decision did not contain a boolean allow value"

    return decision["allow"], json.dumps(decision, sort_keys=True)


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    passed = True
    compliant_total = compliant_allowed = 0
    noncompliant_total = noncompliant_blocked = 0

    print("H1 fixture results")
    for case in manifest["cases"]:
        input_path = ROOT / case["file"]
        expected_allow = case["expected_allow"]
        actual_allow, detail = evaluate(input_path, POLICY)
        case_passed = actual_allow == expected_allow
        passed &= case_passed

        if expected_allow:
            compliant_total += 1
            compliant_allowed += int(actual_allow)
        else:
            noncompliant_total += 1
            noncompliant_blocked += int(not actual_allow)

        status = "PASS" if case_passed else "FAIL"
        outcome = "ALLOW" if actual_allow else "BLOCK"
        print(f"{status} {case['file']}: expected "
              f"{'ALLOW' if expected_allow else 'BLOCK'}, got {outcome}")
        if not case_passed or not actual_allow:
            print(f"  {detail}")

    print("\nFail-closed checks")
    failure_total = failure_blocked = 0
    for check in manifest["fail_closed"]:
        input_path = ROOT / check["file"]
        policy_path = ROOT / check.get("policy", "policy.rego")
        actual_allow, detail = evaluate(input_path, policy_path)
        blocked = not actual_allow
        failure_total += 1
        failure_blocked += int(blocked)
        passed &= blocked
        status = "PASS" if blocked else "FAIL"
        print(f"{status} {check['name']}: {'BLOCK' if blocked else 'ALLOW'}")
        if not blocked:
            print(f"  {detail}")

    print("\nPilot counts")
    print(f"Detection: {noncompliant_blocked}/{noncompliant_total}")
    print(f"Compliant cases allowed: {compliant_allowed}/{compliant_total}")
    print(f"Fail-closed checks: {failure_blocked}/{failure_total}")
    if not passed:
        print("One or more checks failed. Do not report the pilot as passing.")
        return 1

    print("All starter checks passed. These synthetic examples do not establish "
          "PCI DSS compliance or EOS runtime compatibility.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
