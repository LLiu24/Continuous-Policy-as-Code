# Three-Hypothesis Implementation Plan

This plan follows the hypothesis statements in the research proposal (kept
outside this repository).
It describes the H1 policy pilot, the constrained H2 prototype, and future H3
work. Plans are not results, and meeting a small synthetic test target does not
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
  fields; and the permit exactly matches an approved flow with a purpose.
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
- The current synthetic smoke set is a policy-behavior check, not an
  independent compliance assessment, vendor-syntax validation, or evidence
  that the research targets generalize.

## H2: Generate and test a policy spec from written access rules

### In plain language

The prototype accepts a narrow, predefined set of PCI DSS 1.3.1 inbound-CDE
statements and turns each one into a policy spec: a small JSON document with
the rule values (default action, fields that must match exactly, fields that
need specific addresses, business-purpose requirement, supported platforms).
It does not write Rego. One reviewed H1 policy reads the spec from data and
evaluates the H1 examples with it. A person reviews any proposed spec;
generated specs are never activated automatically.

This changes the proposal's H2 wording from "synthesize Rego" to "generate a
schema-valid policy spec". Keeping the policy logic fixed means a generator can
only get a value wrong, never the code, and reviewers approve a short JSON diff.

### Implemented prototype

- `h1-pilot/policy_spec.json` is the reviewed spec. `h1-pilot/policy.rego`
  reads it as `data.spec` and refuses any spec that is missing, malformed, or
  weaker than this baseline (for example `default_action: permit` or a dropped
  exact-match field). Refusal blocks every input.
- `h2-pilot/h2_nlacp_cases.json` contains 20 curated variants of the same
  requirement and the expected spec.
- `h2-pilot/nlacp_synthesizer.py` is a deterministic local parser, not an LLM
  or general natural-language parser. It rejects unknown vocabulary, missing
  control clauses, conflicting or overly broad instructions, and statements
  longer than 2,000 characters. Its vocabulary is built from the same phrases
  as the 20 test cases, so passing them shows consistency only.
- `check_spec_shape` is the schema check (keys, types, allowed values).
  `permissive_differences` lists every way a spec accepts more than the
  reviewed one. `validate_policy_spec` is the activation contract: shape check
  plus an exact match with the reviewed spec.
- `h2-pilot/run_h2.py` first checks the H1 baseline, then checks each
  generated spec and evaluates the shared policy with it against all 20 H1
  samples: 400 decisions in total. Specs are temporary by default;
  `--output-dir` keeps them for human review.

### Run and interpret H2

```sh
python3 -m unittest discover -s h2-pilot -p 'test_*.py' -v
python3 h2-pilot/run_h2.py
```

| Metric | Target | What it measures |
|---|---|---|
| Schema-valid specs | >= 90% | Generated specs that pass the shape check (replaces compile rate) |
| Exact spec match | reported; 100% required in this prototype | Specs identical to the reviewed spec, ignoring list order |
| Unsafe acceptances | 0 | Specs weaker than the reviewed spec in any field |
| Unauthorized cases blocked | >= 95% | Over expected-block samples × schema-valid specs |
| Authorized cases allowed | >= 85% | Over expected-allow samples × schema-valid specs |
| Decisions matching H1 | 100% required | Same allow/block as the reviewed spec |

The 95% and 85% thresholds and the 90% schema-valid threshold are adapted from
the metrics reported by Prose2Policy (Gupta and Sreenivasamurthy, 2026): 95.3%
compile rate, 98.9% negative-test pass rate, and 82.2% positive-test pass rate
on the ACRE dataset. The 85% authorized target is higher than Prose2Policy's
own result. Because H2 now produces a spec, its numbers are not directly
comparable with Prose2Policy's compile rate; that paper is cited for the
metrics and for validating extracted fields against a schema before use.

The reported per-statement timing covers parsing and spec checks only; it
excludes OPA evaluation. The prototype has no manual-authoring baseline and
no numeric synthesis-velocity target, so it does not demonstrate a speedup or
support a “days to minutes” claim. The curated, synthetic examples test
consistency with this H1 pilot, not broad natural-language understanding,
independent control interpretation, production-network behavior, or PCI DSS
compliance.

### Safety boundary

This is a supervised feasibility prototype, not an autonomous policy-writing
or deployment service. A reviewer must approve the requirement mapping,
expected cases, and any spec change. The local prototype makes no network
calls and does not activate or deploy a generated spec.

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
