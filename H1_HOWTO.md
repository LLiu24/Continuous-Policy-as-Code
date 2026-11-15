# H1 Pilot: Beginner How-To

This local demonstration evaluates 20 synthetic network examples against a
small Rego policy for PCI DSS v4.0.1 Requirement 1.3.1. It includes 10 Arista
EOS and 10 Cisco IOS-XE CLI excerpts, each paired with a hand-authored
normalized JSON input. **There is no CLI parser**: OPA evaluates the JSON, not
the vendor CLI text.

This is a policy-behavior exercise, not a PCI DSS assessment. The policy checks
that a CDE inbound permit is specific, has a matching approved-flow record,
and that unmatched traffic defaults to deny. A human must verify that the
recorded business purpose is actually necessary and approved.

## What you need

- A checkout of this repository.
- OPA CLI (`opa version`).
- Python 3.9 or later (`python3 --version`); the runner uses only the standard
  library.

## 1. Review the requirement and examples

Read [the PCI DSS 1.3.1 reference](./pci-dss-section-1-3.md) and
[the three-hypothesis implementation plan](./VALIDATION_PLAN.md). Review the
20 CLI excerpts in `h1-pilot/samples/cli/` and their matching entries in
`h1-pilot/samples/normalized_devices.json`.

The samples are synthetic and manually authored. They have not been parsed
with vendor software, captured from devices, or validated against a running
EOS or IOS-XE image. The approved-flow list is treated as trusted input; Rego
checks exact matching, not the real-world need or legitimacy of an approval.

## 2. Check the policy and unit tests

From the repository root, run:

```sh
opa version
opa check h1-pilot/policy.rego
opa test h1-pilot/policy.rego h1-pilot/policy_test.rego -v
```

The tests cover an approved scoped permit, an unapproved broad permit, a
non-deny default, and incomplete input. A failed check means the policy does
not match the expected behavior; investigate it before proceeding.

## 3. Run the synthetic sample gate

```sh
python3 h1-pilot/run_h1.py
```

The current example set has 10 expected allows, 10 expected blocks, and three
fail-closed checks (incomplete JSON, malformed JSON, and a missing policy
file). The runner reports each result and exits non-zero if an expected
decision differs.

The Python wrapper is a simulated gate. An OPA execution error or unusable
decision blocks the simulated change and is reported as an error outcome; do
not count it as a valid policy denial.

## 4. Inspect one normalized decision

For example, evaluate the standalone compliant JSON input:

```sh
opa eval \
  --format pretty \
  --data h1-pilot/policy.rego \
  --input h1-pilot/fixtures/compliant_input.json \
  data.h1.decision
```

This checks normalized JSON only. It does not interpret the associated
EOS/IOS-XE CLI excerpt.

## 5. Record and interpret results

Record the date, OPA/Rego versions, OS, commands, expected and actual decisions,
and any failures or deviations. Report counts with denominators:

- Non-compliant cases blocked / 10.
- Compliant cases allowed / 10.
- Fail-closed checks blocked / 3.

If measuring time, label Python runner duration as whole local script
wall-time, not OPA engine latency. This small, synthetic set cannot establish
the research hypothesis's performance across AI-generated changes, vendor
implementations, or production networks. Do not claim PCI DSS compliance from
these results.
