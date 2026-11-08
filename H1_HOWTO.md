# H1 Pilot: Beginner How-To

This guide walks through a small, local H1 demonstration: evaluate six
normalized configuration examples with OPA, then confirm that invalid input
or an evaluation failure blocks the simulated deployment.

The starter rule is **illustrative only**. It flags unrestricted inbound
`permit` rules to a CDE destination in the normalized input. It has not been
mapped to a specific PCI DSS v4.0.1 Requirement 1.3 sub-requirement. Do not
describe the starter results as evidence of PCI DSS compliance until you
select and verify the exact requirement and its testing procedure in the
official standard, then adjust the rule and cases accordingly.

The fixtures are synthetic. OPA does not parse Arista EOS CLI. The example EOS
configuration shape is represented directly as hand-authored JSON; there is
no EOS CLI parser or EOS 4.33.5M device validation in this pilot.

## What you need

- macOS or Linux terminal (instructions use `cd` and `python3`)
- Git checkout of this repository
- OPA CLI (`opa version` should work)
- Python 3.9 or later (`python3 --version` should work)

Python is used only to run the local gate and summarize results. It requires no
extra packages.

## Step 1: Open the project folder

In the VS Code terminal, run:

```sh
cd /Users/lj/CodingProjects/Continuous-Policy-as-Code
```

If you cloned the repo somewhere else, use that folder instead. Confirm the
tools are available:

```sh
opa version
python3 --version
```

If `opa` is missing on macOS and Homebrew is installed:

```sh
brew install opa
```

## Step 2: Choose and record the PCI DSS requirement

Before calling this a PCI DSS test, open the official **PCI DSS v4.0.1**
Requirements and Testing Procedures document. Choose one testable sub-requirement
under Requirement 1.3 that can be represented by the fields in the fixture.
Record:

- exact requirement identifier and wording;
- the relevant testing procedure;
- why the normalized fields and allow/deny cases test it; and
- the official document citation/page.

Do not assume the starter “unrestricted inbound permit” rule is an exact
interpretation of a PCI DSS requirement. If no requirement has yet been
verified, you can still run the files as a tool demonstration, but label the
result **illustrative, not PCI DSS validation**.

## Step 3: Understand the files

The starter files are in [`h1-pilot/`](./h1-pilot/):

- `policy.rego` — example Rego decision rule.
- `policy_test.rego` — three small OPA unit tests.
- `fixtures/` — six valid normalized JSON examples, plus incomplete and
  malformed inputs for fail-closed checks.
- `manifest.json` — expected allow/block result for each case.
- `run_h1.py` — simulates the gate: only a successful OPA `allow: true`
  decision proceeds; OPA errors and unusable results block.

Review the six case labels in `manifest.json` **before** running the tests.
Expected outcomes should be based on the chosen requirement, not changed to
match whatever the policy happens to return.

The JSON examples include a device label (`Arista EOS 4.33.5M`) to make the
target explicit. They are hand-authored fixtures, not configurations captured
from an EOS image. The policy checks only the normalized `firewall_rules`
fields; it does not interpret EOS CLI.

## Step 4: Check the Rego policy

From the project folder, run:

```sh
opa check h1-pilot
```

No output and exit status 0 means the policy compiles. If OPA reports an error,
read the file and line in the error, fix the policy, then rerun the check.
Keep a note of any changes.

## Step 5: Run the unit tests

```sh
opa test h1-pilot/policy.rego h1-pilot/policy_test.rego -v
```

All three tests should pass: a scoped CDE rule is allowed, an unrestricted
inbound permit to CDE is denied, and missing required input is denied. A
failed test means the policy behavior differs from its test expectation; do
not continue to claim a passing result until you understand and document it.

## Step 6: Run the six-case gate pilot

```sh
python3 h1-pilot/run_h1.py
```

The starter should report:

- detection: **3/3** non-compliant cases blocked;
- compliant cases allowed: **3/3**; and
- fail-closed checks: **3/3** (incomplete normalized input, malformed JSON,
  and missing policy file).

These are expected starter-fixture counts, not results from an independent
PCI DSS evaluation. If a count differs, examine the case output and OPA error,
record the failure, and fix the implementation or labels only after
independently reviewing the expected behavior.

The Python wrapper is the simulated deployment gate. It treats a non-zero OPA
exit, missing policy, malformed JSON, or unusable decision as **BLOCK**. Do
not treat an OPA error as a valid policy denial; report it as a fail-closed
error outcome.

## Step 7: Check one decision by hand

For example, inspect the unrestricted CDE case directly:

```sh
opa eval \
  --format pretty \
  --data h1-pilot/policy.rego \
  --input h1-pilot/fixtures/noncompliant_wildcard_to_cde.json \
  data.h1.decision
```

The result should have `"allow": false` and a violation message. Change the
input to the scoped compliant fixture and rerun; it should have `"allow":
true`. This command evaluates normalized JSON, not EOS CLI.

## Step 8: Record the pilot

Create a results note in your research records (not by editing the expected
labels after seeing the output). Include:

1. Date, OPA version, Rego version, OS, and commands run.
2. The exact PCI DSS v4.0.1 requirement and testing-procedure citation—or
   clearly mark the run illustrative if it has not been verified.
3. For each of the six cases: expected outcome, observed outcome, and pass or
   fail.
4. The detection count (`blocked non-compliant / 3`), compliant allow count
   (`allowed compliant / 3`), and fail-closed count (`blocked error cases /
   3`).
5. Any policy edits, test failures, errors, or deviations.
6. Clearly state that the examples are synthetic and that no EOS parser,
   running EOS image, production deployment, or general PCI DSS compliance
   claim was tested.

If you measure time, use `python3 h1-pilot/run_h1.py` wall time and label it
**whole local script runtime**, not OPA engine latency. This six-case pilot
cannot support p95/p99 or a claim that H1's target generalizes.

## Step 9: What to conclude

The strongest valid conclusion from this starter is that the example gate
allowed the three labeled compliant fixtures, blocked the three labeled
non-compliant fixtures, and blocked the three injected failure cases. Only
after verifying a specific PCI DSS sub-requirement and adapting the policy
and cases can you describe the run as a small H1 feasibility pilot. Even then,
the small synthetic sample does not prove a 100% blocking rate for real-world
configurations.
