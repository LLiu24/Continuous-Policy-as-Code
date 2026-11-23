# Three-Hypothesis Implementation Plan

This plan follows the hypothesis statements in the research proposal (kept
outside this repository).
It describes the H1 policy pilot; the H2 test harness, its no-model baseline
(arm 3), and the arm 1 language-model pipeline, which is built but not yet
run; and future H3 work. Plans are not results, and meeting a small synthetic test target does not
prove enterprise-wide effectiveness or PCI DSS compliance.

## H1: Block unsafe CDE inbound rules before deployment

### In plain language

Before a network change is deployed, check its inbound rules for the
cardholder data environment (CDE). Allow only specific flows that match a
separately approved flow record. If the input is incomplete, the default is
not deny, or a permit is broader than its approval, block the change.

### Selected control and limits

- **Control:** PCI DSS v4.0.1 Requirement 1.3.1, inbound traffic to the CDE.
  See [the section reference](./pci-dss-section-1-3.md).
- **Policy check:** the normalized input says the default inbound action is
  `deny`; every permit has specific source, destination, protocol, and port
  fields; and the permit exactly matches an approved flow with a purpose. The
  rule values come from the reviewed spec in `h1-pilot/policy_spec.json`; a
  missing or weaker spec blocks every input.
- **Trust boundary:** Rego checks that an approval record is present and
  matches the permit. It cannot decide whether the business purpose is truly
  necessary or whether the approval was legitimate. Those facts must be
  independently reviewed and supplied to the normalized input.
- **Samples:** 20 synthetic device examples: 10 Arista EOS and 10 Cisco
  IOS-XE. Each CLI excerpt is paired by name with an entry in
  `h1-pilot/samples/normalized_devices.json`. Five examples per vendor are
  expected to allow and five to block.
- **No parser:** the CLI excerpts are illustrative source examples. Their
  normalized JSON is hand-authored; no EOS or IOS-XE parser, device image, or
  production network is involved.

### Implementation steps

1. Verify the selected 1.3.1 wording and the configuration evidence expected
   by testing procedures 1.3.1.a and 1.3.1.b.
2. Freeze the 20 synthetic CLI examples, normalized inputs, and expected
   decisions before evaluating them. Review labels independently of Rego.
3. Run `opa check`, the Rego unit tests, and `h1-pilot/run_h1.py`. Preserve
   failures and OPA errors; do not change expected labels just to make tests
   pass.
4. If testing the research hypothesis about AI-generated configurations,
   add a separately identified set of AI-generated examples. Preserve the
   original prompts and outputs and have a reviewer label them before policy
   evaluation. The current hand-authored samples do not test AI generation.
5. Record the OPA/Rego versions, OS, commands, results, errors, and any timing
   method. Treat script wall time as end-to-end local process time, not OPA
   engine latency.

### Measures and interpretation

- Detection rate: blocked non-compliant cases / all labeled non-compliant
  cases. The research target is 100%.
- False suppression rate: blocked compliant cases / all labeled compliant
  cases. The research target is 0%.
- If measuring latency, report p50/p95 and how they were measured; research
  targets are p50 <= 10 ms, p95 <= 25 ms, and total policy verification
  overhead below 1% of CI/CD execution time. Measure a representative
  baseline before calculating overhead. Do not infer these from this fixture
  test or from Python subprocess wall time.
- Wider check: on the 270 independently labeled mutations in H2 layer D
  (200 expected blocks, 70 expected allows), the policy matched 270/270
  labels. The labels come from a mutation table, not from running the policy,
  but one author wrote them and they have not been independently reviewed.
- The current synthetic smoke set is a policy-behavior check, not an
  independent compliance assessment, vendor-syntax validation, or evidence
  that the research targets generalize.

## H2: Translate a written requirement into tested Rego

### Revised hypothesis (testable form)

The proposal's H2 assumed its own outcome ("cuts policy update cycles from days
to minutes", "removes manual authoring bottlenecks", "stops silent compliance
drift") and had no metric that could catch a policy that compiles and passes
its own tests but is weaker than the requirement. The testable form is:

> **H2:** An automated pipeline that uses a language model to translate a
> reviewed natural-language access requirement (PCI DSS 1.3.1, inbound CDE)
> into Rego, with closed-loop validation (`opa check`, Regal lint, and unit
> tests, with up to *k* repair attempts), will:
> (a) produce policies that compile without manual edits in >= 90% of cases;
> (b) block >= 95% and allow >= 85% of independently labeled scenarios;
> (c) accept **no** policy weaker than the requirement, and refuse invalid or
> contradictory requirements; and
> (d) take less author time than a person writing the same policy by hand.
>
> **Null:** the pipeline misses any of (a)–(c), or is not faster than manual
> authoring.

"Days to minutes", "removes bottlenecks", and "stops silent compliance drift"
are dropped from H2. Each would need its own measurement (for example, time
from a requirement change to a validated policy, under H3).

The 90%, 95%, and 85% thresholds are adapted from Prose2Policy (Gupta and
Sreenivasamurthy, 2026), which reported a 95.3% compile rate, a 98.9%
negative-test pass rate, and an 82.2% positive-test pass rate on the ACRE
dataset. The 85% target is higher than Prose2Policy's own result. Prose2Policy
generated its tests from the same extracted elements as its policies; here the
scenarios are labeled independently (layer D) to avoid correlated errors.

### Arms

Every arm runs on the same statements (layers A and B) and the same labeled
decisions (layer D).

| Arm | Output | Role | Status |
|---|---|---|---|
| 1. Language model → Rego | Rego, with test/repair loop (lint not yet) | The pipeline H2 claims; comparable to Prose2Policy | Implemented, not yet run (`h2-pilot/arm1_llm_rego.py`) |
| 2. Language model → spec | Spec read by the fixed H1 policy | Tests whether constraining the output is safer | Planned |
| 3. Phrase parser → spec | Spec read by the fixed H1 policy | No-model baseline | Implemented (`h2-pilot/run_h2.py`) |
| 4. Human author → Rego | Rego, timed | Baseline for claim (d) | Planned |

Only dummy data is sent to a language model. This keeps network details out of
an AI service, the information-disclosure risk the proposal cites from
NIST AI 600-1. Live model runs belong in a manual or scheduled workflow that
saves raw prompts and outputs; pull-request CI replays recorded outputs.

### Metrics

| Metric | Target | What it measures |
|---|---|---|
| Compile rate, first pass and after repair | >= 90% (first pass reported separately) | Arm 1 policies that pass `opa check` without manual edits |
| Repair attempts | reported | Attempts needed per statement |
| Schema-valid specs | >= 90% | Arms 2–3: specs that pass the shape check |
| Unauthorized scenarios blocked | >= 95% | Layer D expected-block inputs × policies |
| Authorized scenarios allowed | >= 85% | Layer D expected-allow inputs × policies |
| Unsafe acceptances | 0 | Policies or specs weaker than the requirement; layer B statements with a weaker meaning that are accepted |
| Correct refusals | reported | Layer B statements refused, grouped by reason |
| Author time | lower than arm 4 | Wall time and hands-on time per statement |

### Datasets

`h2-pilot/datasets/` holds three frozen, dummy-data datasets with a
[datasheet](./h2-pilot/datasets/README.md) and SHA-256 hashes: layer A, 20
curated phrasings of the requirement; layer B, 23 statements that must be
refused; layer D, 270 labeled decision inputs made by mutating the 10
compliant H1 samples (labels come from a mutation table, not from the policy).
The labels have not yet been checked by a second, independent labeller.

### Implemented so far: arm 3 and the shared harness

- `h1-pilot/policy_spec.json` is the reviewed spec, and `h1-pilot/policy.rego`
  reads it as `data.spec`. The policy refuses a missing, malformed, or weaker
  spec, which blocks every input. Arms 2 and 3 use this fixed policy.
- `h2-pilot/nlacp_synthesizer.py` (arm 3) is a fixed phrase matcher, not a
  language model. Its vocabulary is built from the layer A phrases, so its
  layer A result shows consistency only.
- `h2-pilot/run_h2.py` runs arm 3 on all three layers and checks the reviewed
  policy against the layer D labels.

```sh
python3 -m unittest discover -s h2-pilot -p 'test_*.py' -v
python3 h2-pilot/run_h2.py                    # layer B reported, not gating
python3 h2-pilot/run_h2.py --strict-layer-b   # fail on layer B unsafe acceptances
```

Arm 3 results (2026-11-22, OPA 1.22.2):

| Measure | Result |
|---|---|
| Layer A exact spec match | 20/20 |
| Layer D: reviewed policy matches labels | 270/270 |
| Layer D: arm 3 specs match labels | 5,400/5,400 |
| Layer B refused | 18/23 (78.3%) |
| Layer B unsafe acceptances | 5 |

The five unsafe acceptances each add a weakening sentence, written in the
parser's vocabulary, to a valid statement; the parser ignores extra sentences.
Layer B is therefore reported, not gating, for this baseline. **None of these
results is evidence for H2**, which requires arm 1 and arm 4.

### Arm 1: language model → Rego

`h2-pilot/arm1_llm_rego.py` sends each layer A and layer B statement to Claude
Opus 5.5 (adaptive thinking, effort `high`, structured JSON output, server-side
refusal fallback). The model returns a Rego policy in package `h2_arm1` with
its own unit tests, or a refusal. The closed loop runs `opa check`,
`opa test` on the model's tests, and a contract check that
`data.h2_arm1.decision.allow` is a boolean, and sends any errors back for up
to three attempts. **Regal linting is not in the loop yet**, a stated deviation
from "closed-loop linting" in the hypothesis.

The prompt describes the input format and the gate's environment (supported
platforms, canonical addresses, fail closed on malformed input) but not the
reviewed spec. The model never sees the layer D labels. Final policies are
scored on the 20 H1 samples and the 270 layer D inputs. A policy that allows
any expected-block input counts as an unsafe acceptance, however well it does
on its own tests. Model-written Rego runs under a restricted OPA capabilities
file with no network, runtime, random, or clock built-ins, and every OPA call
has a timeout (60 seconds per step) so an expensive policy fails instead of
hanging the run. Case IDs are checked before they are used as file names, and
`--replay` should only be used on runs you trust, because it executes their
Rego (inside the same restrictions). `--budget-usd` (default $25 per run) stops
further API calls once the estimated spend reaches the limit.

Every prompt, response, attempt, error, timing, and token count is recorded
under `h2-pilot/runs/arm1/<run-id>/`; `--replay` re-scores a recorded run
without calling the API. Plan: three repeats of layers A and B, because model
output varies between runs.

```sh
/opt/homebrew/bin/python3.13 -m venv .venv          # the SDK needs Python >= 3.10
.venv/bin/pip install --require-hashes -r h2-pilot/requirements-arm1.txt
ant auth login                                       # or export ANTHROPIC_API_KEY
.venv/bin/python h2-pilot/arm1_llm_rego.py --layers A --limit 1   # smoke test
.venv/bin/python h2-pilot/arm1_llm_rego.py --repeats 3            # full run
.venv/bin/python h2-pilot/arm1_llm_rego.py --replay h2-pilot/runs/arm1/<run-id>
```

A preflight Models API lookup stops the script before any run if credentials
or model access are missing. The estimated cost is $5–15 per repeat at Opus
5.5 list prices; the script reports token use and an estimate after each run.

### Safety boundary

H2 is supervised research, not an autonomous policy-writing or deployment
service. A reviewer must approve the requirement mapping, labeled scenarios,
and any generated policy or spec before it is used. Generated output is never
activated or deployed automatically. Arm 3 makes no network calls; the model
arms send only dummy data.

## H3: Help reviewers understand and prioritize risky changes

### In plain language

Show reviewers which proposed network changes look risky, why they look risky,
and what systems or CDE flows could be affected. Use a clear score and
explanation so leaders can review a critical change faster; the dashboard
does not make the approval decision.

### Simple implementation plan

1. Define a small evaluation-event record with a change identifier, policy
   result, findings, affected device/zone labels, timestamp, and hashes of the
   normalized input and policy bundle. Exclude credentials and unnecessary
   sensitive configuration.
2. Define a documented, deterministic risk rubric. Start with a few
   explainable factors such as CDE exposure, rule breadth, finding severity,
   and missing evidence. Show each factor that contributed to a score; do not
   present the score as a compliance determination.
3. Build a small dashboard over synthetic evaluation events. Show risk bands,
   affected labels, policy findings, trend, and missing evidence, with a way
   to inspect the reason behind each score.
4. Ask reviewers to assess the same set of scenarios once with the dashboard
   and once using the existing manual review materials. Record review time,
   decisions, agreement, and corrections. Define the comparison procedure
   before the exercise.
5. Also measure the research proposal's evidence metrics: audit emission
   latency (target <= 10 ms), payload size (<= 2 KB/event), record coverage
   (100%), and SHA-256 integrity verification (100%). Measure these separately
   from review-time improvement.
6. Keep a person responsible for final decisions. Do not connect this
   prototype to live deployment or claim a faster review cycle until the
   comparison has been measured.

### Scope mismatch to resolve

The research proposal describes H3 as a risk-scoring dashboard, but its listed
metrics focus on audit records and hashes. The implementation playbook instead
frames H3 mainly as evidence provenance. This plan follows the research
proposal: evidence records support the dashboard, while review-time and
decision measures test the dashboard hypothesis separately. Reconcile this
definition before expanding H3 beyond a prototype.
