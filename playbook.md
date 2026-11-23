# H1/H2 Pilot Playbook

This local demonstration includes an H1 Rego policy for PCI DSS v4.0.1
Requirement 1.3.1 and the H2 test harness with its no-model baseline. H1
evaluates 20 synthetic network examples: 10 Arista EOS and 10 Cisco IOS-XE CLI
excerpts, each paired with hand-authored normalized JSON. The H2 baseline
(arm 3) maps natural-language statements to a validated policy spec that the
same H1 policy reads. The H2 pipeline itself, a language model that writes
Rego, is planned (see [`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md)). **There is
no CLI parser**: OPA evaluates normalized JSON, not the vendor CLI text.

This is a policy-behavior exercise, not a PCI DSS assessment. The policy checks
that a CDE inbound permit is specific, has a matching approved-flow record,
and that unmatched traffic defaults to deny. A human must verify that the
recorded business purpose is actually necessary and approved.

## What you need

- A checkout of this repository.
- OPA CLI (`opa version`).
- Python 3.9 or later (`python3 --version`) for H1 and the H2 baseline.
- Jinja2 is needed only for the optional template demonstration; install it
  with `python3 -m pip install -r h1-pilot/requirements.txt`.
- For H2 arm 1 only: Python 3.10 or later, the packages in
  `h2-pilot/requirements-arm1.txt`, and Anthropic credentials
  (`ant auth login` or `ANTHROPIC_API_KEY`). Arm 1 calls a paid API.

## 1. Review the requirement and examples

Read [the PCI DSS 1.3.1 reference](./pci-dss-section-1-3.md) and
[the three-hypothesis implementation plan](./VALIDATION_PLAN.md). Review the
20 CLI excerpts in `h1-pilot/samples/cli/` and their matching entries in
`h1-pilot/samples/normalized_devices.json`.

The samples are synthetic and manually authored. All data is dummy data:
every IP address is IPv6 from the range reserved for documentation
(2001:db8::/32, RFC 3849), using hex words that read as fake: CDE hosts such as
2001:db8:cafe::10 and sources such as 2001:db8:dead:beef::/64. Each CLI file
also starts with a `! DUMMY DATA` comment line, and each JSON input file has a
`_dummy_data` note saying so. Every other value is visibly marked as fake:
hostnames (`dummy-eos-01`), the ACL name (`DUMMY-CDE-IN`), flow and approval IDs
(`DUMMY-FLOW-01`), rule names (`dummy-cde-https`), business purposes
(`Dummy purpose: ...`), and OS versions (`0.0.0-dummy`). Vendor, OS, and
interface names are real because the policy and CLI syntax need them. The
samples have not been parsed with vendor software, captured from devices, or
validated against a running EOS or IOS-XE image. The approved-flow list is
treated as trusted input; Rego checks exact matching, not the real-world need
or legitimacy of an approval.

## 2. Check the policy and unit tests

From the repository root, run:

```sh
opa version
opa fmt --list --fail h1-pilot
opa check --strict h1-pilot/*.rego h1-pilot/policy_spec.json
opa test h1-pilot/*.rego h1-pilot/policy_spec.json -v
```

The policy reads its rule values from the reviewed spec in
`h1-pilot/policy_spec.json` (`data.spec`). The tests cover an approved scoped
permit, an unapproved broad permit, a non-deny default, incomplete input,
noncanonical CIDR forms, and a missing or weakened spec, which must block.
Approved-flow source and destination values must be valid, canonical IP/CIDR
values; the policy rejects aliases that could otherwise be normalized
differently by a renderer. A failed check means the policy does not match the
expected behavior; investigate it before proceeding.

These policy and sample checks also run in
[GitHub Actions](./.github/workflows/h1-policy-check.yml) on pull requests,
and on pushes to `main`, that change `h1-pilot/` or this how-to. The workflow
can also be started manually. It checks Rego formatting, strict syntax, and
tests, evaluates the 20 normalized samples and fail-closed cases, and runs the
template checks. The H2 checks run in their own
[workflow](./.github/workflows/h2-spec-check.yml). This is a CI test gate
only; it does not approve or deploy a network change.

## 3. Run the synthetic sample gate

```sh
python3 h1-pilot/run_h1.py
```

The current example set has 10 expected allows, 10 expected blocks, and five
fail-closed checks (incomplete JSON, malformed JSON, a missing policy file, a
missing policy spec, and a weakened spec with a permit default). The runner
reports each result and exits non-zero if an expected decision differs.

For a wider check, `python3 h2-pilot/run_h2.py` also evaluates the policy on
270 independently labeled mutations of the compliant samples (H2 layer D) and
reports how many decisions match their labels.

The Python wrapper is a simulated gate. An OPA execution error or unusable
decision blocks the simulated change and is reported as an error outcome; do
not count it as a valid policy denial.

## Optional: render sample device configurations

The template demonstration uses four distinct corpus samples: EOS-01 and
IOSXE-01 are expected to allow; EOS-06 and IOSXE-06 are expected to block.
For each sample it renders a candidate configuration, compares that text with
the paired CLI fixture, and then evaluates the sample's normalized JSON with
OPA.

```sh
python3 -m pip install -r h1-pilot/requirements.txt
python3 -m unittest discover -s h1-pilot -p 'test_*.py' -v
python3 h1-pilot/render_h1_samples.py
```

The templates are
`h1-pilot/templates/arista_eos_acl.j2` and
`h1-pilot/templates/cisco_iosxe_acl.j2`. They use
`h1-pilot/samples/normalized_devices.json` for policy/flow values and
`h1-pilot/render_context.json` for sample hostnames, ACL names, and interfaces.
The renderer reuses the OPA evaluator in `h1-pilot/run_h1.py`. It accepts only
canonical IPv6 prefixes inside the documentation range `2001:db8::/32` and
rejects anything else instead of silently normalizing it. Hostname, ACL name,
and interface values must match narrow patterns, so a stray space or newline
cannot add a config line. It also refuses input the templates cannot render
faithfully: a default other than deny,
explicit deny rules, protocols other than tcp/udp, and ports that are not a
single number from 1 to 65535. Without this, the rendered config could differ
from what the policy evaluated (for example `permit ipv6 any any eq any`).

Important boundary: the renderer does **not** parse the generated CLI. OPA
evaluates the same hand-authored normalized JSON that was used to render the
candidate; the text comparison checks template output against four synthetic
fixtures (all 16 renderable CLI files also match the templates). Nothing is
deployed to a device.

## 4. Inspect one normalized decision

For example, evaluate the standalone compliant JSON input:

```sh
opa eval \
  --format pretty \
  --data h1-pilot/policy.rego \
  --data h1-pilot/policy_spec.json \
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
- Fail-closed checks blocked / 5.
- Layer D decisions matching their labels / 270 (from `h2-pilot/run_h2.py`).

If measuring time, label Python runner duration as whole local script
wall-time, not OPA engine latency. This small, synthetic set cannot establish
the research hypothesis's performance across AI-generated changes, vendor
implementations, or production networks. Do not claim PCI DSS compliance from
these results.

## H2: Run arm 1 (language model → Rego)

Arm 1 calls the Anthropic API and needs Python 3.10 or later and credentials.
It sends only dummy data.

```sh
/opt/homebrew/bin/python3.13 -m venv .venv
.venv/bin/pip install --require-hashes -r h2-pilot/requirements-arm1.txt
ant auth login                                       # or export ANTHROPIC_API_KEY
.venv/bin/python h2-pilot/arm1_llm_rego.py --layers A --limit 1   # smoke test
.venv/bin/python h2-pilot/arm1_llm_rego.py --repeats 3
```

Each run is recorded under `h2-pilot/runs/arm1/<run-id>/` and can be re-scored
offline with `--replay`. Regal linting is not part of the loop yet. See
[`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md) for what the metrics mean.

## H2: Run the baseline (arm 3) on the datasets

```sh
python3 -m unittest discover -s h2-pilot -p 'test_*.py' -v
python3 h2-pilot/run_h2.py
```

The parser recognizes only the bounded phrase patterns in
`h2-pilot/nlacp_synthesizer.py`. It rejects unsupported or contradictory
statements rather than guessing. The 20 curated inputs in
`h2-pilot/datasets/layer_a_curated.json` all express the same H1 contract; they
are not independent PCI DSS interpretations or a general language benchmark.
Layer B (`layer_b_negative.json`) holds 23 statements the parser must refuse,
and layer D (`layer_d_mutations.json`, built by `h2-pilot/build_layer_d.py`)
holds 270 labeled decision inputs. See the
[datasheet](./h2-pilot/datasets/README.md).

Each statement becomes a policy spec, not Rego. The runner checks the spec's
shape, compares it with the reviewed spec in `h1-pilot/policy_spec.json`,
flags any field where it is weaker, and evaluates the shared H1 policy with
that spec against all 20 labeled samples and the 270 layer D inputs. It prints
schema-valid specs, exact matches, unsafe acceptances, unauthorized blocking,
authorized allowance, H1 parity, layer D label agreement, layer B refusals by
reason, and per-statement parsing time (which excludes OPA evaluation). The run
fails on any parity mismatch, layer D disagreement, or weaker layer A spec.
Layer B unsafe acceptances are reported but do not fail the run unless
`--strict-layer-b` is given; this baseline is known to accept five of them.

Generated specs are temporary by default. To keep them for review, use
`python3 h2-pilot/run_h2.py --output-dir /path/to/specs`. They never replace
`h1-pilot/policy_spec.json`. Reviewers must check the requirement mapping and
expected spec before adopting any change. This baseline is not evidence for H2
and does not prove PCI DSS compliance or broad NLACP understanding.
