# Three-Hypothesis Implementation Plan

This plan follows the hypothesis statements in
[the research proposal](./Research_Continuous%20policy-as-code_LingjingLiu.md).
It separates the small H1 policy pilot from the future H2 and H3 prototypes.
Plans are not results, and meeting a small synthetic test target does not prove
enterprise-wide effectiveness or PCI DSS compliance.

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

## H2: Help turn written access rules into tested Rego

### In plain language

Give a tool a short natural-language access rule. Have it draft Rego, check
whether the code compiles, and test whether it allows and blocks the right
examples. A person reviews the result; generated policy is never deployed
automatically.

### Simple implementation plan

1. Choose three short natural-language access-policy statements for the same
   verified control. Write the expected allow/block examples before generating
   any policies.
2. Record one fixed model/tool version and prompt template. For each statement,
   save the exact prompt and unedited generated Rego.
3. Run `opa check` on each first output. Record compilation success and elapsed
   time. If testing a repair loop, save every attempt and keep first-pass
   results separate from repaired results.
4. Test each compiled policy against an independently written decision table
   with authorized and unauthorized cases. Use `opa test` where practical;
   preserve failures rather than silently editing generated code.
5. For comparison, have a person author an equivalent policy for each same
   statement. Record elapsed time, hands-on time, retries, and repairs for
   both approaches.
6. Report raw counts and all three paired times. Compare them with the
   proposal's targets (>= 90% compilation, >= 95% unauthorized cases blocked,
   and >= 85% authorized cases allowed), but do not claim “days to minutes”
   unless the measured manual baseline actually took days.

### Safety boundary

This is a supervised feasibility experiment, not an autonomous policy-writing
or deployment service. A reviewer must approve the requirement mapping,
expected cases, and final policy. Do not send sensitive network configurations
to an unapproved model or service.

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
