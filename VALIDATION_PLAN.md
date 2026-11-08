# H1 and H2 Feasibility Pilot

This is a four-hour, two-week feasibility pilot (two hours per week), not a
full validation of the research hypotheses. It is based on
[the research proposal](./Research_Continuous%20policy-as-code_LingjingLiu.md)
and [the implementation playbook](./implementation_pac.md). The playbook's
broader 60-configuration, 15-prompt, and H3 scope is not feasible within this
time budget.

## 1. Pilot scope and boundaries

- **Compliance scope:** PCI DSS v4.0.1, Requirement 1.3 (network access
  to/from the cardholder data environment). In the first work session, select
  one testable sub-requirement under 1.3 and verify its exact wording and
  testing procedure in the official standard. Record the identifier and
  rationale before writing the policy. Do not copy the playbook's PCI DSS or
  NIST mappings without checking them; NIST controls and H3 are out of scope
  for this pilot.
- **Device target:** Arista EOS 4.33.5M. Start with documented, synthetic EOS
  CLI examples and hand-authored normalized JSON fixtures. OPA evaluates the
  JSON; it does not parse EOS CLI. Implementing a general EOS parser and
  validating against a running EOS image are out of scope. Do not describe the
  synthetic fixtures as device-captured or EOS-runtime-validated.
- **Tools:** Use the locally installed OPA CLI. Record the actual OPA and Rego
  versions used for the run.
- **H1:** Demonstrate one local, simulated pre-deployment gate for the selected
  control: allow only when input is valid, OPA succeeds, and the policy
  decision allows it. No production deployment or real CI service integration
  is required.
- **H2:** Conduct a small, human-supervised NLACP-to-Rego feasibility probe
  using the same control and a single recorded model/tool configuration. The
  playbook provides prompts and compile/test examples, but not a verified
  automated LLM synthesis service. Do not describe manual prompting as a
  completed automated pipeline.
- **Out of scope:** H3 evidence logging, multiple PCI DSS/NIST controls,
  60-case corpus generation, 15 NLACPs, model/prompt optimization, broad
  vendor coverage, production CI/CD integration, and statistical claims about
  general enterprise effectiveness.

## 2. H1 pilot: policy gate

### Test set and procedure

1. Prepare **six small normalized JSON cases** for the selected control:
   three expected compliant and three expected non-compliant. Where available,
   base some cases on AI-generated Arista EOS CLI examples created before
   policy evaluation. Freeze and retain the original outputs; independently
   review and label them against the selected requirement. If needed, create
   controlled, documented mutations to ensure the set contains both compliant
   and non-compliant examples. Include relevant boundary or missing-field
   cases within the six where possible. Record expected outcomes independently
   of the Rego rule. These are synthetic fixtures, not device-validated
   configurations.
2. Write the Rego policy and OPA unit tests for those cases. Use the OPA
   version recorded above and verify the policy with `opa check` and `opa
   test`.
3. Exercise a local gate or test wrapper that simulates deployment. Verify
   that a non-compliant decision, malformed/incomplete input, OPA error, or
   missing policy prevents the simulated deployment step.
4. Run each case through the gate and record its input, expected result,
   actual result, and any error. Do not tune expected labels to make the
   policy pass.

### Pilot measures

- Detection: blocked non-compliant cases / 3.
- False blocking: compliant cases incorrectly blocked / 3.
- Fail-closed checks: number of injected error cases that prevent the
  simulated deployment / number attempted.
- Record timing only as an exploratory local measurement. If timing the
  `opa eval` subprocess, label it as **CLI process wall time** (including
  process startup), not OPA engine evaluation latency. Report parser time
  separately if any parsing is implemented. Do not use a tiny pilot to claim
  p95/p99 service performance, `<1%` CI/CD overhead, or that H1's 100% target
  generalizes.

## 3. H2 pilot: NLACP-to-Rego

### Test set and procedure

1. Write **three short NLACP statements** describing variations of the same
   selected control. Prepare expected behavior before generating policies.
2. Manually submit each statement to the recorded model/tool configuration
   once to generate Rego. Save the exact input and raw generated Rego. Do not
   manually edit generated Rego before calculating the first-pass compilation
   result. Pre-generated network configuration examples can inform H1 but do
   not test this H2 synthesis step.
3. Check each output with `opa check`; then test it against a small,
   independently written decision table containing two authorized and two
   unauthorized examples per statement (12 decisions total). Use `opa test`
   where practical and retain failures.
4. For the same three statements, record the time to author an equivalent
   policy manually. For both workflows, measure elapsed time from receiving the
   statement to a compiled, passing policy, and separately record hands-on
   time, retries, and repairs. This is a descriptive comparison, not a
   statistically powered timing study.

### Pilot measures

- Compilation: first-pass compiled outputs / 3 attempts. If an attempt was
  not made or no output was produced, report it as a failure, not a successful
  empty denominator.
- Unauthorized cases denied / 6; authorized cases allowed / 6.
- Report the three paired manual versus assisted cycle times, hands-on time,
  retries, and repair counts. Treat the research targets (>=90% compilation,
  >=95% unauthorized blocking, >=85% authorized allowance, and “days to
  minutes”) as reference targets only; this pilot is too small to establish
  that they generalize. Do not claim “days to minutes” unless the measured
  manual baseline actually takes days.

## 4. Two-week timebox

### Week 1 — 120 minutes

| Time | Work | Output |
|---|---|---|
| 20 min | Verify OPA; select and verify one PCI DSS v4.0.1 Requirement 1.3 sub-requirement | Recorded versions and requirement mapping |
| 30 min | Define normalized JSON fields and prepare six labeled cases, using frozen AI-generated examples where available | Small fixture set and expected outcomes |
| 45 min | Implement one Rego policy and unit tests; run `opa check` and `opa test` | Passing or documented failing H1 baseline |
| 25 min | Add/run the simulated fail-closed gate, including error cases | H1 pilot observations |

### Week 2 — 120 minutes

| Time | Work | Output |
|---|---|---|
| 20 min | Prepare three NLACP statements and independent decision tables | Frozen H2 pilot inputs |
| 45 min | Generate three Rego outputs; run first-pass `opa check` | Raw outputs and compilation results |
| 35 min | Run positive/negative tests and matched manual authoring trials | H2 outcomes and timing notes |
| 20 min | Summarize results, limitations, and follow-up work | Pilot report |

If work overruns, preserve the fixed scope and report incomplete measures; do
not silently expand the four-hour budget.

## 5. Reporting and validity checks

1. Report raw counts and denominators alongside percentages, observed times,
   tool versions, and all failures. Mark unmeasured values **N/A**.
2. The small, hand-authored case set is a debugging/feasibility sample, not
   evidence that performance generalizes to other controls, configurations,
   vendors, or production networks. Report results as a pilot, not as
   confirmation of H1 or H2.
3. Do not copy the playbook's example benchmark table or manuscript paragraph
   as results. They contain example values, not measurements from this run.
4. Review the playbook's benchmark labeling before reuse: the substring check
   `"compliant_" in file_path` also matches filenames containing
   `"non_compliant_"`, so it can mislabel negative cases. Test labels
   independently and verify the confusion-matrix counts against the
   hand-authored expected outcomes.
5. A zero-attempt compilation denominator is **N/A**, not 100%. Keep attempted
   NLACPs as the denominator, count first-pass failures, and report any repaired
   results separately.
6. Preserve the selected requirement citation, synthetic fixtures, normalized
   schema, policy/tests, raw H2 prompts and outputs, command results, and a
   concise pilot-results table. Keep the optional EOS 4.33.5M lab compatibility
   experiment as future work requiring authorized image access.
