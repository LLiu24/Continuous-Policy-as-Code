# PCI DSS 1.3.1: requirement, H1/H2 implementation, and sample results

This guide compares PCI DSS v4.0.1 Requirement 1.3.1 with the code currently
in this repository. The pilot focuses on inbound traffic to the cardholder
data environment (CDE). It covers the H1 policy check and the H2 test harness
with its no-model baseline. The H2 pipeline itself (arm 1, a language model
that translates a requirement into Rego) is built and tested with a fake model
but has not been run against a real model yet. These are synthetic
demonstrations, not a PCI DSS assessment.

## Side-by-side overview

| PCI DSS section | What the requirement is about | What this repository checks | Sample result |
|---|---|---|---|
| **1.3.1 — Inbound traffic** | Allow only inbound traffic that is necessary; specifically deny all other traffic. Testing procedures 1.3.1.a and 1.3.1.b call for examining standards and network-control configurations. | The H1 Rego policy checks a normalized input: inbound default action is `deny`; each permit is specific and exactly matches an approved flow's source, destination, protocol, and destination port; required device and flow fields are present. | 20 synthetic cases: 10 expected allows and 10 expected blocks. The runner matched all 20 expected decisions. |

The policy implementation is in [`h1-pilot/policy.rego`](./h1-pilot/policy.rego).
The source requirement text and the pilot's stated scope are in
[`pci-dss-section-1-3.md`](./pci-dss-section-1-3.md).

H2 is a policy-authoring experiment for this same control, not another PCI DSS
requirement and not a separate natural-language access-control policy (NLACP)
for every device.

## How 1.3.1 maps to the code

| Control idea | Representation in the pilot | What the policy does |
|---|---|---|
| Keep the interpretation reviewable | The reviewed spec in [`policy_spec.json`](./h1-pilot/policy_spec.json), read as `data.spec` | Takes its rule values from the spec: default action, exact-match fields, specific-address fields, business-purpose requirement, and supported platforms. A missing, malformed, or weaker spec blocks every input. |
| Identify the device being checked | `input.device` in the normalized JSON | Accepts a non-empty version for a platform the spec supports (Arista EOS or Cisco IOS-XE). |
| Make unmatched inbound traffic fail closed | `input.cde_ingress.default_action` | Requires the value `deny`. |
| Describe what is allowed | `input.cde_ingress.rules` | For each `permit`, checks that source, destination, protocol, and destination port match an approved flow. |
| Connect a permit to an approval record | `input.cde_ingress.approved_flows` and each rule's `approval_id` | Requires an exact match on approval ID and the four traffic fields. Each approved flow must also have a non-empty business purpose. |
| Handle incomplete or unsupported evidence safely | Required JSON fields and supported-value checks | Defaults to `allow := false`; invalid input, noncanonical approved-flow addresses, or any violation prevents an allow decision. |

The original sample gate evaluates the hand-authored JSON in
[`normalized_devices.json`](./h1-pilot/samples/normalized_devices.json) with
OPA and compares the decision with the sample's expected label.
[`run_h1.py`](./h1-pilot/run_h1.py) runs that gate across all 20 cases.

The added template demonstration renders four selected sample records to
candidate IPv6 ACL CLI, then evaluates the **same normalized JSON** with the
existing Rego policy. It compares each generated CLI string with its
corresponding synthetic CLI fixture; all 16 renderable CLI files match the
templates exactly. **There is still no EOS or IOS-XE CLI parser**:
OPA does not inspect the generated CLI, and neither runner deploys to a
device. The exact text comparison is a template check for those four examples,
not proof that a real device would enforce the configuration.

## H2: requirement-level NLACP, harness, and baseline

H2 tests whether an automated pipeline can translate a reviewed
natural-language requirement into Rego that compiles, blocks and allows the
right scenarios, and never accepts a weaker policy. The testable hypothesis and
its four arms (language model to Rego, language model to spec, phrase-parser
baseline, and a timed human author) are in
[`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md). The harness, the phrase-parser
baseline (arm 3), and the arm 1 pipeline code exist; arm 1 has not been run
yet. **The results below are from arm 3 and are not evidence for H2.**

NLACP belongs at the **policy-intent level**. A reviewed natural-language
statement describes the control and its approved interpretation. In arm 3, a
fixed phrase matcher turns that intent into a policy spec, a short JSON
document with the rule values, and one fixed, reviewed Rego policy reads the
spec and evaluates normalized configuration inputs from many in-scope devices.
Devices are policy inputs, not separate NLACP prompts.

```mermaid
flowchart LR
    REQ["PCI DSS 1.3.1<br/>plus reviewed interpretation"]
    INTENT["One canonical NLACP<br/>for this policy intent"]
    SPEC["Candidate policy spec<br/>schema-checked, not active"]
    REVIEWED["Reviewed spec<br/>policy_spec.json"]
    DEVICE["Each device's normalized<br/>candidate input"]
    EVAL["Shared versioned Rego<br/>reads data.spec"]
    RESULT["Per-device allow/block<br/>and findings"]

    REQ --> INTENT --> SPEC -. "human review" .-> REVIEWED --> EVAL --> RESULT
    DEVICE --> EVAL
```

The reviewed spec is [`policy_spec.json`](./h1-pilot/policy_spec.json), and
[`policy.rego`](./h1-pilot/policy.rego) reads it as `data.spec`. The policy
refuses a spec that is missing, malformed, or weaker than that baseline (for
example a permit default or a dropped exact-match field), and refusal blocks
every input. Decisions with the reviewed spec are identical to the earlier
hardcoded policy on all 20 samples, violation messages included.

In the current H2 test corpus, the single policy intent is expressed as **20
curated paraphrases** in [`layer_a_curated.json`](./h2-pilot/datasets/layer_a_curated.json).
They vary the wording of the same inbound-CDE rule: scope, deny by default,
allow approved flows only, exactly match source/destination/protocol/port,
use specific addresses, and require a business purpose. All 20 should map to
the reviewed spec. They are parser test cases, not 20 device-specific
policies or a production requirement to maintain 20 prompts.

[`nlacp_synthesizer.py`](./h2-pilot/nlacp_synthesizer.py) uses a deterministic
bounded phrase grammar; it is not an LLM or a general-purpose language
understander. Its vocabulary is built from the same phrases as the test cases.
It rejects unsupported, incomplete, or conflicting wording. Each spec it
produces is schema-checked, compared with the reviewed spec, and checked for
any field where it would accept more than the reviewed spec.

[`run_h2.py`](./h2-pilot/run_h2.py) checks the H1 baseline, then evaluates the
shared policy with each generated spec against the same 20 normalized H1
device examples. Thus, 20 wording test cases × 20 device examples produce 400
benchmark decisions. This all-to-all run is a reproducible test design; it
does not mean every device needs its own NLACP. Generated specs are temporary
unless `--output-dir` is supplied, and the runner never activates them.

### Arm 3 (baseline) results and limits

One local run of the phrase-parser baseline produced:

| Measure | Result | Research target |
|---|---:|---:|
| Schema-valid specs | 20/20 (100%) | >= 90% |
| Exact match with reviewed spec | 20/20 | Required by this prototype |
| Unsafe acceptances (layer A specs) | 0 | 0 |
| Unauthorized examples blocked | 200/200 (100%) | >= 95% |
| Authorized examples allowed | 200/200 (100%) | >= 85% |
| Decisions matching H1 | 400/400 (100%) | Exact parity required by this prototype |
| Layer D: reviewed policy matches labels | 270/270 | 100% |
| Layer D: generated specs match labels | 5,400/5,400 | 100% |
| Layer B refused | 18/23 (78.3%) | Reported |
| Layer B unsafe acceptances | **5** | 0 |
| NLACP-to-validated-spec time | 0.087 ms median; 0.100 ms p95 | No numeric synthesis-velocity target |

The timing covers parsing and spec checks in Python only; it excludes OPA
evaluation. It was measured with Python 3.9.6 and OPA 1.22.2. The GitHub
Actions workflows pin the same OPA version (1.22.2) but use Python 3.11. The
thresholds are adapted from
Prose2Policy's reported metrics; see [`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md).

Layer B exposes a real parser weakness. Five statements (H2B-04 to H2B-08) add
one weakening sentence, written in the parser's own vocabulary, to an otherwise
valid statement, for example "A business purpose cannot be required." The
parser checks that each required phrase is present but ignores extra
sentences, so it accepts them. The spec it returns is still the strict reviewed
spec, but it accepted text whose meaning is weaker. Layer B is therefore
reported rather than gating for this baseline (`--strict-layer-b` makes it
gate).

The layer A result shows consistency on the curated phrases and H1 fixtures. It does
not demonstrate general natural-language understanding, independent
interpretation of PCI DSS, AI-generated policy, a speedup over manual
authoring, production device behavior, or PCI DSS compliance. The added
specific-address, exact-match, and business-purpose constraints are the H1
pilot's operational interpretation; they are not all literal phrases in
Requirement 1.3.1.

## Hypothetical change to PCI DSS 1.3.1

If PCI DSS 1.3.1 were revised to explicitly require a catch-all deny rule in
every inbound CDE access list, the pilot would need these changes. This is a
hypothetical wording change, not a claim about the current PCI DSS text.

| Area | Files or evidence | Required update |
|---|---|---|
| Requirement mapping | `pci-dss-section-1-3.md`; `PCI_DSS_1.3_IMPLEMENTATION.md`; `VALIDATION_PLAN.md` | Record the revised wording, interpretation, and acceptance criteria. |
| Policy | `h1-pilot/policy.rego` | Require an explicit deny-all rule in the normalized inbound rules, not only a `default_action` of `deny`. |
| Sample evidence | `h1-pilot/samples/normalized_devices.json`; `h1-pilot/samples/cli/*.cfg` | Represent explicit deny rules where present and retain missing-rule or unattached-ACL samples as negative cases. |
| Tests | `h1-pilot/policy_test.rego` | Allow a compliant explicit deny and block a missing deny rule. |
| Validation | `.github/workflows/h1-policy-check.yml`; `opa check`; `opa test`; `h1-pilot/run_h1.py` | Run the checks in CI and confirm the expected decision for every sample. |

The CLI review matters because the current files are not all equivalent:
16 of the 20 CLI snippets contain `deny ipv6 any any`; `EOS-07` and `IOSXE-07`
have an inbound ACL but no explicit deny line; `EOS-10` and `IOSXE-10` have
no inbound ACL attached. Yet **none** of the 20 normalized sample records
currently contains a deny-action rule. The current policy checks the
`default_action` field; it does not verify that a corresponding explicit
deny line exists in the sample configuration.

### Example: wording, device snippet, and policy check

The current PCI DSS v4.0.1 wording for 1.3.1 says:

> Inbound traffic to the CDE is restricted ... to only traffic that is
> necessary. All other traffic is specifically denied.

In the pilot's [`eos-01.cfg`](./h1-pilot/samples/cli/eos-01.cfg), the
illustrative rule is:

```text
! DUMMY DATA - IP addresses are from the IPv6 documentation range 2001:db8::/32 (RFC 3849)
ipv6 access-list DUMMY-CDE-IN
   10 permit tcp 2001:db8:dead:beef::/64 host 2001:db8:cafe::10 eq 443
   20 deny ipv6 any any
interface Ethernet1
   ipv6 access-group DUMMY-CDE-IN in
```

Read this as a narrow inbound TCP/443 permit from one source subnet to one
destination host, followed by an explicit deny for other IP traffic. The
`Ethernet1` attachment marks the ACL direction as inbound. The paired
normalized sample in
[`normalized_devices.json`](./h1-pilot/samples/normalized_devices.json)
represents the host as `2001:db8:cafe::10/128`, sets `default_action` to
`deny`, and associates the permit with `DUMMY-FLOW-01`.

The Rego policy checks the normalized representation, for example:

```rego
deny contains "CDE inbound traffic must default to deny" if {
    valid_input
    input.cde_ingress.default_action != "deny"
}
```

It also requires a permit to match an approved flow on its approval ID,
source, destination, protocol, and destination port. The policy can confirm
that an approval record is present and matches; it cannot decide whether the
business need or approval itself is legitimate.

## If the 1.3.1 control changes

For the hypothetical revision above, the implementation needs to represent
the explicit deny rule as data and require it in Rego. For example, the
normalized `rules` array could encode the EOS line `deny ipv6 any any` like this:

```json
{
  "name": "deny-all",
  "source": "any",
  "destination": "any",
  "protocol": "ipv6",
  "destination_port": "any",
  "action": "deny"
}
```

Then add a policy condition that looks for a deny rule matching all sources
and destinations, and report a violation if one is missing. Keep the existing
`default_action == "deny"` check unless the authoritative revised wording
changes that requirement too. If the revised wording also requires the
explicit deny to be the *last* rule, the normalized schema must preserve rule
order (for example with sequence numbers) and the policy/tests must verify
that order.

For the example normalized record above, the policy addition could look like:

```rego
has_explicit_deny_all if {
    some rule in input.cde_ingress.rules
    rule.action == "deny"
    rule.source == "any"
    rule.destination == "any"
    rule.protocol == "ip"
    rule.destination_port == "any"
}

deny contains "An explicit catch-all deny rule is required" if {
    valid_input
    not has_explicit_deny_all
}
```

This checks for a normalized catch-all deny entry; it does not parse the CLI
or verify ACL ordering. Ordering must be represented and checked separately if
the revised requirement calls for it.

| What changes | Files and information to update |
|---|---|
| Verify and record the revised requirement | Update the exact PCI wording/version in [`pci-dss-section-1-3.md`](./pci-dss-section-1-3.md) from the authoritative source; revise the control mapping and testing notes in [`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md) and this guide. |
| Enforce explicit deny in policy | Update [`h1-pilot/policy.rego`](./h1-pilot/policy.rego) to require an explicit catch-all deny rule, in addition to the current checks. The current rule schema already allows `action: "deny"`, but the policy does not currently require such a rule. |
| Represent configuration evidence | Update [`h1-pilot/samples/normalized_devices.json`](./h1-pilot/samples/normalized_devices.json) and [`h1-pilot/fixtures/compliant_input.json`](./h1-pilot/fixtures/compliant_input.json) to include normalized deny-rule records where they exist. Keep absent deny rules absent in negative examples. |
| Prove both outcomes | Update [`h1-pilot/policy_test.rego`](./h1-pilot/policy_test.rego) with an allow case containing an explicit catch-all deny and a deny case where it is missing. Review expected results in the sample corpus; add an isolated sample if existing negative cases fail for multiple reasons. |
| Review the vendor CLI evidence | The 16 snippets already containing `deny ipv6 any any` can remain as examples; keep `EOS-07`/`IOSXE-07` and `EOS-10`/`IOSXE-10` as negative examples or add separate corrected examples. This pilot still has no parser, so the JSON-to-CLI correspondence remains manually authored. |
| Re-run and explain results | Run the checks below and update [`playbook.md`](./playbook.md) and the implementation/results guide. [`h1-pilot/run_h1.py`](./h1-pilot/run_h1.py) and [`h1-pilot/manifest.json`](./h1-pilot/manifest.json) need no change if the corpus shape and number of samples remain the same. |

After implementation, run from the repository root:

```sh
opa fmt --list --fail h1-pilot
opa check --strict h1-pilot/*.rego h1-pilot/policy_spec.json
opa test h1-pilot/*.rego h1-pilot/policy_spec.json -v
python3 h1-pilot/run_h1.py
```

Review the changed decisions and inputs before treating a passing test run as
evidence. The pilot remains a synthetic policy-behavior check; it does not
become an assessment of deployed network controls just because the new test
passes.

## Sample-device results

The sample corpus contains five expected allows and five expected blocks for
each vendor. The runner reported that every actual decision matched its
expected label.

| Device samples | Expected allow | Expected block | Result |
|---|---:|---:|---|
| Arista EOS (`EOS-01`–`EOS-10`) | 5/5 | 5/5 | All 10 matched |
| Cisco IOS-XE (`IOSXE-01`–`IOSXE-10`) | 5/5 | 5/5 | All 10 matched |
| **Total** | **10/10** | **10/10** | **20/20 matched** |

The expected blocks exercise these cases on both vendors:

| Sample IDs | Reason represented in normalized input | Why the policy blocks |
|---|---|---|
| `EOS-06`, `IOSXE-06` | A permit uses a wildcard/broad source. | A permit must match an approved flow with specific traffic fields. |
| `EOS-07`, `IOSXE-07` | The default action is `permit`. | The inbound default must be `deny`. |
| `EOS-08`, `IOSXE-08` | A permit has no approval reference. | The permit cannot match an approved flow. |
| `EOS-09`, `IOSXE-09` | A permit does not match the approved flow, such as using a different port. | All compared traffic fields must match exactly. |
| `EOS-10`, `IOSXE-10` | The default-action evidence is missing. | Required input is incomplete, so the policy does not allow it. |

The expected allows (`EOS-01`–`EOS-05` and `IOSXE-01`–`IOSXE-05`) have a
specific permit matching an approved flow and a `deny` default in the
normalized input.

A wider set tests the same policy on **270 independently labeled inputs**
(H2 layer D): each of the 10 compliant samples with one of 27 single changes,
such as a source widened to `any`, a port mismatch, a missing approval ID, or
a non-canonical address (200 expected blocks), and harmless changes such as a
port changed on both the flow and the rule (70 expected allows). The labels
come from a mutation table written from the reviewed interpretation, not from
running the policy. The policy matched **270/270** labels. See the
[datasheet](./h2-pilot/datasets/README.md).

The runner also exercised five fail-closed cases: incomplete JSON, malformed
JSON, a missing policy file, a missing policy spec, and a weakened spec with a
permit default. It reported **5/5 blocked**. The missing and weakened specs are
blocked by the policy itself. The malformed input and missing policy are
evaluation errors, not normal policy-denial decisions; the runner reports those as errors that block the
simulated gate.

To reproduce the sample gate from the repository root:

```sh
python3 h1-pilot/run_h1.py
```

In the run summarized here, the command reported all 20 sample decisions and
all five fail-closed checks as passing (OPA CLI 1.22.2).

## What these results do—and do not—show

They show that, for this small, hand-authored input set and the 270 labeled
mutations of it, the policy and runner produced the expected allow/block
outcomes. They do **not** show that:

- every PCI DSS 1.3.1 testing procedure has been completed;
- the approved flows are truly necessary or the approvals are legitimate;
- vendor CLI syntax was parsed or validated against EOS/IOS-XE devices;
- the policy is effective on production networks or on a broader set of
  configurations; or
- the organization is PCI DSS compliant.

In particular, the approval list and business-purpose statements are trusted
inputs. A reviewer or separate approval process must establish their
legitimacy and necessity. See [`playbook.md`](./playbook.md) and
[`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md) for additional run instructions
and evaluation limitations.

## Device ACLs and Rego do different jobs

| | Device ACL or other network control | Rego policy |
|---|---|---|
| **Where it runs** | On the network device, in the forwarding or routing control plane. | In a policy evaluation step, such as a CI job before a change is approved or deployed. |
| **What it evaluates** | A live packet or route against device rules such as source, destination, protocol, port, interface, or prefix. | Structured intent, normalized configuration, approvals, scope, and time limits. |
| **What it does** | Permits, denies, or filters traffic/routes at runtime. | Returns a decision and findings about a proposed change; it does not install a config or handle packets. |
| **Relationship** | Enforces the network behavior after deployment. | Checks that the proposed behavior matches policy before deployment. It complements, rather than replaces, the device control. |

For PCI DSS 1.3.1, the ACL in
[`eos-01.cfg`](./h1-pilot/samples/cli/eos-01.cfg) permits a narrow TCP/443
flow and denies other IP traffic. The device ACL is what actually filters
packets. The current Rego policy checks the hand-authored normalized version
of that rule and its approval record; it does not parse the CLI or filter
packets. It also checks a normalized `default_action` of `deny`, not the
presence of an explicit deny line in the CLI.

A second example is **BGP route filtering**. A router's prefix-list or route
policy can filter which prefixes are accepted from or advertised to a peer.
Rego can check a proposed routing change against approved intent—for example,
that a peer is only sent the approved `2001:db8:cafe::/48` prefix and not a
broader unapproved prefix. The router's route filter still enforces the rule at
runtime; Rego is the pre-change check.

## Ideal automated workflow: intent to deployed change

This is the ideal future-state design. Each box lists a suggested filename
with an extension; paths marked `proposed` are examples and are not all
present in this repository. AI may draft the mapping, policy, and tests, but
it cannot activate them: a compliance reviewer verifies the source and
approves the tested change. The draft is validated in a sandbox against
independently labeled scenarios, failed checks go back to the drafter for a
bounded number of attempts, and a requirement that is contradictory or
incomplete is refused rather than drafted. In the network path, approved intent is the normal
source for config generation. A separate exception intent is a narrowly
scoped overlay for named devices and a validity window.

```mermaid
flowchart TD
    subgraph P1["Phase I: Source & Integration"]
        direction LR
        SRC["Regulatory Source<br/>PCI DSS edition and clause<br/><br/><small>proposed: requirements/source-registry.yml</small>"]
        MON["Monitor Source Updates<br/>Flag possible revisions<br/><br/><small>proposed: workflows/regulatory-source-monitor.yml</small>"]
        VERIFY_SRC["Review Source Wording<br/>Verify text, edition, applicability<br/><br/><small>proposed: controls/source-review.yml</small>"]
        PENDING["Hold Unconfirmed Update<br/>Keep active policy unchanged<br/><br/><small>proposed: controls/pending-updates.yml</small>"]
        RECORD["Record Control Mapping<br/>Source, clause, criteria, test IDs<br/><br/><small>proposed: controls/PCI-DSS-1.3.1.yml</small>"]
    end
    subgraph P2["Phase II: Policy Authoring & Approval"]
        direction LR
        AI["Draft Policy Changes<br/>Rego, or a spec for a fixed policy; plus tests<br/><br/><small>proposed: policies/h1/policy.rego<br/>policies/h1/policy_spec.json<br/>policies/h1/policy_test.rego</small>"]
        TESTS["Validate Draft in Sandbox<br/>Compile, independent labeled scenarios,<br/>unsafe-acceptance check<br/><br/><small>proposed: workflows/policy-validation.yml<br/>datasets/labeled-scenarios.json</small>"]
        APPROVE{"Approve Policy Evidence<br/>Compliance reviewer decision<br/><br/><small>proposed: approvals/policy-review.yml</small>"}
        BUNDLE["Version Policy Bundle<br/>Policy plus reviewed spec, traceable release<br/><br/><small>proposed: policies/h1/manifest.json<br/>policies/h1/policy_spec.json</small>"]
    end
    subgraph P3["Phase III: Intent & Candidate Generation"]
        direction LR
        BASE["Set Baseline Intent<br/>Normal desired state<br/><br/><small>proposed: intents/cde-ingress.yml</small>"]
        EX["Scope Exception Intent<br/>Reason, approval, validity window<br/><br/><small>proposed: intents/exceptions/DUMMY-EXC-1042.yml</small>"]
        INV["Load Device Inventory<br/>Targets and capabilities<br/><br/><small>proposed: inventory/devices.yml</small>"]
        RESOLVE["Resolve Target Intent<br/>Apply active scoped overlay<br/><br/><small>proposed: src/resolve_intent.py</small>"]
        TEMPLATE["Render Device Configuration<br/>Vendor-specific templates<br/><br/><small>proposed: templates/arista_eos_acl.j2<br/>templates/cisco_iosxe_acl.j2</small>"]
        NORMALIZE["Normalize Candidate Configuration<br/>Generate policy input and diff<br/><br/><small>proposed: src/normalize_candidate.py</small>"]
    end
    subgraph P4["Phase IV: Security & Compliance"]
        direction LR
        OPA["Evaluate Policy Candidate<br/>Flows, default deny, exception scope<br/><br/><small>proposed: policies/h1/policy.rego<br/>policies/h1/policy_spec.json</small>"]
        BLOCK["Block Policy Failure<br/>Report policy findings<br/><br/><small>proposed: artifacts/policy-report.json</small>"]
        EXPIRED["Reject Expired Exception<br/>Require reapproval or revert review<br/><br/><small>proposed: artifacts/exception-finding.json</small>"]
    end
    subgraph P5["Phase V: Progressive Delivery"]
        direction LR
        ROUTE{"Route Change Risk<br/><br/><small>proposed: artifacts/risk-routing.json</small>"}
        AUTO["Auto-Deploy Routine Change<br/>Low-risk path<br/><br/><small>proposed: artifacts/auto-deploy.json</small>"]
        HUMAN["Review High-Risk Change<br/>Exception or elevated risk<br/><br/><small>proposed: approvals/change-184.yml</small>"]
        REJECT["Reject Unapproved Change<br/><br/><small>proposed: artifacts/rejection.json</small>"]
        DEPLOY["Deploy Approved Artifact<br/><br/><small>proposed: artifacts/deployment-record.json</small>"]
    end
    subgraph P6["Phase VI: Runtime Observability"]
        direction LR
        VERIFY_NET["Verify Runtime State<br/>Record drift and result<br/><br/><small>proposed: artifacts/postcheck.json</small>"]
        TIMER["Schedule Expiry Event<br/>Re-evaluate exception<br/><br/><small>proposed: workflows/exception-expiry.yml</small>"]
        REMEDIATE["Reapprove Or Revert<br/>Open controlled remediation<br/><br/><small>proposed: artifacts/remediation-task.json</small>"]
    end

    SRC --> MON --> VERIFY_SRC
    VERIFY_SRC -->|"confirmed"| RECORD
    VERIFY_SRC -. "unconfirmed" .-> PENDING
    RECORD --> AI --> TESTS --> APPROVE
    TESTS -. "failed checks fed back (bounded attempts)" .-> AI
    AI -. "requirement refused as invalid" .-> PENDING
    APPROVE -->|"approved"| BUNDLE
    APPROVE -. "revision requested" .-> AI
    APPROVE -. "not approved" .-> PENDING
    BUNDLE --> OPA

    BASE --> RESOLVE
    EX --> RESOLVE
    INV --> RESOLVE
    RESOLVE --> TEMPLATE
    TEMPLATE --> NORMALIZE --> OPA
    EX --> OPA
    EX --> TIMER
    TIMER --> OPA
    OPA -. "policy failure" .-> BLOCK
    OPA -. "expired exception" .-> EXPIRED
    EXPIRED --> BLOCK
    EXPIRED -.-> REMEDIATE
    OPA -->|"policy pass"| ROUTE
    ROUTE -->|"routine"| AUTO --> DEPLOY
    ROUTE -->|"exception or high risk"| HUMAN
    HUMAN -->|"approved"| DEPLOY
    HUMAN -. "rejected" .-> REJECT
    DEPLOY --> VERIFY_NET

    classDef step fill:#ffffff,stroke:#000000,stroke-width:1px,color:#000000;
    classDef decision fill:#ffffff,stroke:#000000,stroke-width:1px,color:#000000;
    classDef failure fill:#ffffff,stroke:#000000,stroke-width:1px,color:#000000;
    class SRC,MON,VERIFY_SRC,RECORD,AI,TESTS,BUNDLE,BASE,EX,INV,RESOLVE,TEMPLATE,NORMALIZE,OPA,AUTO,DEPLOY,VERIFY_NET,TIMER,REMEDIATE step;
    class APPROVE,ROUTE decision;
    class PENDING,BLOCK,EXPIRED,HUMAN,REJECT failure;
```

In this ideal flow, source monitoring raises a candidate update; a compliance
reviewer confirms the authoritative wording and applicability before AI
drafting starts. An unconfirmed update stays pending, leaving the active
policy unchanged. The versioned control record links the exact source and
interpretation to acceptance criteria, tests, and the reviewed Rego change.
Validation does not rely only on tests the drafter wrote for itself: a draft
that compiles and passes its own tests can still be weaker than the
requirement, so it is also scored against scenarios labeled independently of
the drafter, and any draft that allows an expected-block scenario fails. The
drafter may produce Rego directly or a spec read by a fixed, reviewed policy;
H2 arms 1 and 2 compare these.
An expiry event makes an exception invalid for new generation or deployment
until it is reapproved. Rego does not remove a rule already installed on a
device; removal or rollback still needs a controlled change and deployment.

### Current H1/H2 pilot mapped to the same workflow

The next diagram maps the current pilot into the ideal workflow's six phases.
H2 drafts (arm 3 specs and arm 1 Rego) also feed the policy evaluator for the
benchmark; none is activated. Status is encoded by border only:
**thick solid** means implemented and verified within the synthetic pilot
scope; **thin solid** means partial/demo implementation; **dotted** means no
implementation. H2 has its phrase-parser baseline (arm 3) and the arm 1
language-model pipeline, which is built and tested with a fake model but has
not been run against a real model. All nodes use black borders and white
fills. Each step shows its actual filename, or says that no file exists. The
summary below lists the remaining gaps.

```mermaid
flowchart TD
    subgraph P1["Phase I: Source & Integration"]
        direction LR
        SRC["Regulatory Source Text<br/>1.3.1 excerpt retained<br/><br/><small>pci-dss-section-1-3.md</small>"]
        MON["Monitor Source Updates<br/>Not automated<br/><br/><small>No implementation file</small>"]
        VERIFY_SRC["Review Source Wording<br/>Manual guidance only<br/><br/><small>playbook.md</small>"]
        PENDING["Hold Unconfirmed Update<br/><br/><small>No implementation file</small>"]
        RECORD["Record Control Mapping<br/>Human-readable mapping and plan<br/><br/><small>PCI_DSS_1.3_IMPLEMENTATION.md<br/>VALIDATION_PLAN.md</small>"]
    end
    subgraph P2["Phase II: Policy Authoring & Approval"]
        direction LR
        H2GEN["Draft H2 Policy<br/>Arm 3 parser baseline + arm 1 model to Rego<br/>(arm 1 built, not run)<br/><br/><small>h2-pilot/nlacp_synthesizer.py<br/>h2-pilot/arm1_llm_rego.py</small>"]
        LABELS["Independent Labeled Scenarios<br/>Layer D: 270 inputs; layer B: must-refuse<br/>(one labeller so far)<br/><br/><small>h2-pilot/datasets/<br/>h2-pilot/build_layer_d.py</small>"]
        TESTS["H1/H2 Synthetic Validation<br/>Rego/Python tests, sample gates,<br/>layer D agreement, arm 3 benchmark<br/><br/><small>h1-pilot/policy_test.rego<br/>h2-pilot/test_nlacp_synthesizer.py<br/>h2-pilot/test_datasets.py<br/>h2-pilot/test_arm1.py<br/>h2-pilot/run_h2.py<br/>.github/workflows/h1-policy-check.yml<br/>.github/workflows/h2-spec-check.yml</small>"]
        APPROVE{"Approve Policy Release<br/><br/><small>No implementation file</small>"}
        BUNDLE["Static Policy and Spec Files<br/>No release bundle<br/><br/><small>h1-pilot/policy.rego<br/>h1-pilot/policy_spec.json</small>"]
    end
    subgraph P3["Phase III: Intent & Candidate Generation"]
        direction LR
        BASE["Provide Normalized Inputs<br/>Hand-authored synthetic samples<br/><br/><small>h1-pilot/samples/normalized_devices.json</small>"]
        EX["Provide Exception Intent<br/><br/><small>No implementation file</small>"]
        INV["Provide Device Metadata<br/>Four render examples only<br/><br/><small>h1-pilot/render_context.json</small>"]
        RESOLVE["Resolve Target Intent<br/>Select sample and template only<br/><br/><small>h1-pilot/render_h1_samples.py</small>"]
        TEMPLATE["Render Candidate Config<br/>IPv6 ACLs; refuses unrenderable rules;<br/>16 CLI files match templates<br/><br/><small>h1-pilot/templates/arista_eos_acl.j2<br/>h1-pilot/templates/cisco_iosxe_acl.j2</small>"]
        NORMALIZE["Parse Candidate CLI<br/><br/><small>No implementation file</small>"]
    end
    subgraph P4["Phase IV: Security & Compliance"]
        direction LR
        OPA["Evaluate Normalized JSON<br/>Shared policy with reviewed or candidate spec,<br/>or arm 1 Rego (restricted, with timeouts);<br/>CLI not parsed<br/><br/><small>h1-pilot/policy.rego<br/>h1-pilot/run_h1.py<br/>h2-pilot/run_h2.py<br/>h2-pilot/arm1_llm_rego.py</small>"]
        BLOCK["Fail Simulated Gate<br/>Local or CI test failure<br/><br/><small>h1-pilot/run_h1.py<br/>h2-pilot/run_h2.py</small>"]
        EXPIRED["Detect Expired Exceptions<br/><br/><small>No implementation file</small>"]
    end
    subgraph P5["Phase V: Progressive Delivery"]
        direction LR
        ROUTE{"Route By Risk<br/><br/><small>No implementation file</small>"}
        AUTO["Deploy Routine Changes<br/><br/><small>No implementation file</small>"]
        HUMAN["Review High-Risk Changes<br/><br/><small>No implementation file</small>"]
        REJECT["Reject Unapproved Changes<br/><br/><small>No implementation file</small>"]
        DEPLOY["Deploy Approved Changes<br/><br/><small>No implementation file</small>"]
    end
    subgraph P6["Phase VI: Runtime Observability"]
        direction LR
        VERIFY_NET["Verify Live Configuration<br/><br/><small>No implementation file</small>"]
        TIMER["Schedule Exception Expiry<br/><br/><small>No implementation file</small>"]
        REMEDIATE["Reapprove Or Revert<br/><br/><small>No implementation file</small>"]
    end
    SRC --> MON --> VERIFY_SRC
    VERIFY_SRC -->|"confirmed"| RECORD
    VERIFY_SRC -. "unconfirmed" .-> PENDING
    RECORD --> H2GEN --> TESTS --> APPROVE
    LABELS --> TESTS
    TESTS -. "failed check, retry up to 3 (arm 1)" .-> H2GEN
    H2GEN -. "requirement refused" .-> PENDING
    APPROVE -->|"approved"| BUNDLE
    APPROVE -. "revision requested" .-> H2GEN
    APPROVE -. "not approved" .-> PENDING
    BUNDLE --> OPA

    BASE --> RESOLVE
    EX --> RESOLVE
    INV --> RESOLVE
    RESOLVE --> TEMPLATE
    TEMPLATE --> NORMALIZE --> OPA
    EX --> OPA
    EX --> TIMER
    TIMER --> OPA
    OPA -. "policy failure" .-> BLOCK
    H2GEN --> OPA
    OPA -. "expired exception" .-> EXPIRED
    EXPIRED --> BLOCK
    EXPIRED -.-> REMEDIATE
    OPA -->|"policy pass"| ROUTE
    ROUTE -->|"routine"| AUTO --> DEPLOY
    ROUTE -->|"exception or high risk"| HUMAN
    HUMAN -->|"approved"| DEPLOY
    HUMAN -. "rejected" .-> REJECT
    DEPLOY --> VERIFY_NET

    classDef implemented fill:#ffffff,stroke:#000000,stroke-width:3px,color:#000000;
    classDef partial fill:#ffffff,stroke:#000000,stroke-width:1px,color:#000000;
    classDef absent fill:#ffffff,stroke:#000000,stroke-width:1px,stroke-dasharray:1 2,color:#000000;
    class TESTS implemented;
    class SRC,VERIFY_SRC,RECORD,H2GEN,LABELS,BUNDLE,BASE,INV,RESOLVE,TEMPLATE,OPA,BLOCK partial;
    class MON,PENDING,APPROVE,EX,NORMALIZE,EXPIRED,ROUTE,AUTO,HUMAN,REJECT,DEPLOY,VERIFY_NET,TIMER,REMEDIATE absent;
```

In the pilot, `TESTS` has a thick solid border because the Rego tests, H1
sample gate, template checks, dataset checks, arm 1 loop tests (with a fake
model), layer D agreement (270/270), and the arm 3 benchmark run successfully
for their synthetic inputs. `LABELS` is partial because its labels come from
one labeller and have not been independently reviewed. `H2GEN` is partial
because arm 1 has not been run against a real model. Other partial steps have
thin solid borders because they do not form a parsed, automated deployment
pipeline. Dotted-border steps have no implementation file.

Two GitHub Actions workflows run the checks: `h1-policy-check.yml` and
`h2-spec-check.yml`, both with read-only permissions, pinned actions,
hash-pinned dependencies, and timeouts. They run tests and the arm 3
benchmark only; live arm 1 runs are manual and are not part of CI. No
generated policy or spec is activated. There is no automated source-update
monitor, production intent schema, exception/inventory integration, CLI
parser, risk-based approval, device deployment, live verification, or expiry
automation.

### Example intent values

The following YAML is illustrative input data, not a schema implemented by
the current pilot. The addresses are documentation ranges. The synthetic samples
use only the IPv6 range reserved for documentation (2001:db8::/32, RFC 3849),
with hex words that read as fake: CDE hosts in 2001:db8:cafe::/48 and sources
such as 2001:db8:dead:beef::/64. Names, IDs,
purposes, and versions carry a visible `dummy` marker.

```yaml
intent_id: dummy-cde-ingress-baseline
scope:
  zone: CDE
default_action: deny
approved_flows:
  - id: DUMMY-FLOW-01
    source: 2001:db8:dead:beef::/64
    destination: 2001:db8:cafe::10/128
    protocol: tcp
    destination_port: "443"
    business_purpose: Dummy purpose: approved application HTTPS access
```

### Vendor-neutral intent template example

The intent above is data; the template supplies the repeatable structure. This
Jinja-style pseudo-template uses variables for the flow values and loops over
the approved flows instead of embedding a particular source address or port:

```jinja
acl {{ intent.intent_id }} direction inbound
{% for flow in intent.approved_flows %}
permit {{ flow.protocol }} source {{ flow.source }} destination {{ flow.destination }} port {{ flow.destination_port }}
{% endfor %}
{{ intent.default_action }} all
```

With the sample intent values, the vendor-neutral rendered result is:

```text
acl dummy-cde-ingress-baseline direction inbound
permit tcp source 2001:db8:dead:beef::/64 destination 2001:db8:cafe::10/128 port 443
deny all
```

This is illustrative pseudo-configuration, **not device CLI**. In the pilot,
the real templates are vendor-specific: [`arista_eos_acl.j2`](./h1-pilot/templates/arista_eos_acl.j2)
and [`cisco_iosxe_acl.j2`](./h1-pilot/templates/cisco_iosxe_acl.j2).

### Pilot files and roles

| File | Role in this pilot |
|---|---|
| [`normalized_devices.json`](./h1-pilot/samples/normalized_devices.json) | Shared structured sample data: flow fields, device platform, and expected policy outcome. |
| [`render_context.json`](./h1-pilot/render_context.json) | Render-only metadata for the four examples: hostname, ACL name, and interface. |
| [`arista_eos_acl.j2`](./h1-pilot/templates/arista_eos_acl.j2) | Turns permit rules and the default action into an Arista EOS IPv6 ACL. |
| [`cisco_iosxe_acl.j2`](./h1-pilot/templates/cisco_iosxe_acl.j2) | Turns the same fields into a Cisco IOS-XE IPv6 ACL (trailing `sequence` numbers, applied with `ipv6 traffic-filter`). |
| [`policy.rego`](./h1-pilot/policy.rego) | Checks normalized JSON against the rule values in `data.spec`, including canonical approved-flow source and destination addresses, and returns allow/block plus violations. Refuses a missing or weakened spec. It does not parse the generated CLI. |
| [`policy_spec.json`](./h1-pilot/policy_spec.json) | The reviewed policy spec: default action, exact-match and specific-address fields, business-purpose requirement, and supported platforms. |
| [`policy_test.rego`](./h1-pilot/policy_test.rego) | Exercises allowed and blocked policy inputs, including noncanonical IPv4 and IPv6 wildcard CIDR aliases and missing or weakened specs. |
| [`run_h1.py`](./h1-pilot/run_h1.py) | Existing 20-sample gate; its `evaluate` function is reused by the render demonstration. |
| [`test_render_h1_samples.py`](./h1-pilot/test_render_h1_samples.py) | Verifies that all four generated configurations exactly match their sample CLI fixtures, that both vendor renderers reject noncanonical prefixes, IPv4, and addresses outside 2001:db8::/32, and that unrenderable rule shapes are refused. |
| [`render_h1_samples.py`](./h1-pilot/render_h1_samples.py) | Selects four distinct samples, rejects noncanonical prefixes and any address outside the IPv6 documentation range rather than normalizing it, refuses input the templates cannot render faithfully (a non-deny default, explicit deny rules, protocols other than tcp/udp, or anything but one port number), renders each with its vendor template, compares output with the matching CLI fixture, then calls the existing policy evaluator with the sample JSON. |
| [`datasets/`](./h2-pilot/datasets/README.md) | Frozen dummy-data datasets with a datasheet and SHA-256 hashes: layer A (20 curated phrasings of one intent), layer B (23 statements to refuse), layer D (270 labeled mutation inputs). |
| [`build_layer_d.py`](./h2-pilot/build_layer_d.py) | Generates layer D from the compliant H1 samples; labels come from its mutation table, not from the policy. |
| [`arm1_llm_rego.py`](./h2-pilot/arm1_llm_rego.py) | H2 arm 1: a language model writes Rego and its own tests; a closed loop compiles, tests, and repairs; final policies are scored on the H1 samples and layer D. Implemented, not yet run. |
| [`test_arm1.py`](./h2-pilot/test_arm1.py) | Tests the arm 1 loop, sandboxing, scoring, and replay with a fake model (no API calls). |
| [`requirements-arm1.txt`](./h2-pilot/requirements-arm1.txt) | Hash-pinned Anthropic SDK and dependencies for live arm 1 runs (Python >= 3.10). |
| [`test_datasets.py`](./h2-pilot/test_datasets.py) | Checks dataset hashes, that layer D matches a fresh build, label consistency, and dummy-only addresses. |
| [`nlacp_synthesizer.py`](./h2-pilot/nlacp_synthesizer.py) | Deterministic bounded parser plus spec shape check, exact-match check, and detection of specs weaker than the reviewed one; rejects unsupported or ambiguous statements instead of guessing. |
| [`run_h2.py`](./h2-pilot/run_h2.py) | Checks H1 labels, checks each generated spec, evaluates the shared policy with it on all 20 normalized device examples, and reports H2 rates and timing. |
| [`test_nlacp_synthesizer.py`](./h2-pilot/test_nlacp_synthesizer.py) | Tests accepted variants, rejected statements, malformed specs, weaker-spec detection, and list-order handling. |
| [`requirements.txt`](./h1-pilot/requirements.txt) | Pins Jinja2 and MarkupSafe to exact versions with hashes for rendering. |
| [`.github/workflows/h1-policy-check.yml`](./.github/workflows/h1-policy-check.yml) | Runs Rego syntax/tests, H1 samples, and template checks on pull requests and on pushes to `main` that touch H1 files; also supports manual runs. Includes Rego formatting and strict syntax checks. |
| [`.github/workflows/h2-spec-check.yml`](./.github/workflows/h2-spec-check.yml) | Runs the H2 parser tests and spec benchmark when H2 files or the shared policy, spec, or samples change. |
| [`.github/dependabot.yml`](./.github/dependabot.yml) | Proposes weekly updates for the SHA-pinned actions and the hash-pinned Python dependencies. |

The four examples use **one device per scenario**: EOS-01 and IOSXE-01 are
expected to allow; EOS-06 and IOSXE-06 render broad-source permits that Rego
blocks. The rendered text is shown below; each line comes from the relevant
template and that sample's JSON plus render context.

**Arista EOS — EOS-01, Rego ALLOW**

```text
! DUMMY DATA - IP addresses are from the IPv6 documentation range 2001:db8::/32 (RFC 3849)
hostname dummy-eos-01
ipv6 access-list DUMMY-CDE-IN
   10 permit tcp 2001:db8:dead:beef::/64 host 2001:db8:cafe::10 eq 443
   20 deny ipv6 any any
interface Ethernet1
   ipv6 access-group DUMMY-CDE-IN in
```

**Arista EOS — EOS-06, Rego BLOCK**

```text
! DUMMY DATA - IP addresses are from the IPv6 documentation range 2001:db8::/32 (RFC 3849)
hostname dummy-eos-06
ipv6 access-list DUMMY-CDE-IN
   10 permit tcp any host 2001:db8:cafe::60 eq 443
   20 deny ipv6 any any
interface Ethernet6
   ipv6 access-group DUMMY-CDE-IN in
```

**Cisco IOS-XE — IOSXE-01, Rego ALLOW**

```text
! DUMMY DATA - IP addresses are from the IPv6 documentation range 2001:db8::/32 (RFC 3849)
hostname dummy-iosxe-01
ipv6 access-list DUMMY-CDE-IN
 permit tcp 2001:db8:dead:beef::/64 host 2001:db8:cafe::110 eq 443 sequence 10
 deny ipv6 any any sequence 20
interface GigabitEthernet0/0
 ipv6 traffic-filter DUMMY-CDE-IN in
```

**Cisco IOS-XE — IOSXE-06, Rego BLOCK**

```text
! DUMMY DATA - IP addresses are from the IPv6 documentation range 2001:db8::/32 (RFC 3849)
hostname dummy-iosxe-06
ipv6 access-list DUMMY-CDE-IN
 permit tcp any host 2001:db8:cafe::160 eq 443 sequence 10
 deny ipv6 any any sequence 20
interface GigabitEthernet0/5
 ipv6 traffic-filter DUMMY-CDE-IN in
```

In all four cases, the template renders first. The policy decision is based on
the normalized JSON, not by reparsing that rendered text. The template
demonstrates data-to-CLI generation; the Rego policy demonstrates a
pre-deployment decision. Neither step deploys configuration.

A separate, temporary exception could be represented as:

```yaml
intent_id: DUMMY-EXC-1042
kind: exception
scope:
  device_ids: [dummy-cde-edge-01]
flow:
  source: 2001:db8:dead:beef::77/128
  destination: 2001:db8:cafe::10/128
  protocol: tcp
  destination_port: "22"
reason: "Dummy reason: time-bounded maintenance access"
approval_ref: DUMMY-CHG-1042
valid_from: "2026-12-01T01:00:00Z"
expires_at: "2026-12-01T02:00:00Z"
```

The intent resolver would merge `DUMMY-EXC-1042` only while it is active and
only for `dummy-cde-edge-01`. An expired exception should produce a failed
policy result, for example `allow: false` with a `DUMMY-EXC-1042 expired`
violation. In the ideal workflow, CI—not Rego itself—turns that result into a
blocked check and a reapproval or revert task. The current H1 CI workflow does
not implement exception evaluation.

### Requirement-to-Rego stages, triggers, sample inputs/outputs, and tools

Tools are illustrative alternatives, not all selected dependencies. H2 has a
deterministic local baseline (arm 3) and an AI drafting pipeline (arm 1) that
is built but not yet run. AI-generated output remains a proposal until checks
pass and a compliance reviewer approves it.

| Stage | Example trigger | Sample input | Sample output | Up to 3 illustrative tools |
|---|---|---|---|---|
| Detect source update | Official PCI DSS publication, erratum, or version notice | Current source/version and candidate new source/version | Pending update record with source link, version, and changed clause | Official PCI SSC notices, RSS/Atom reader, GRC update queue |
| Verify applicability | New update record created | Authoritative text, edition, clause, and current control mapping | Confirmed requirement record, or pending item; no policy change when unclear | ServiceNow GRC, Archer, OneTrust |
| Record control and traceability | Compliance verification is complete | Exact source citation, clause ID, interpretation, acceptance criteria | Versioned record with control ID and planned test cases | Git, OSCAL, YAML/JSON schema |
| H2 baseline spec proposal (arm 3, implemented) | Run `h2-pilot/run_h2.py` | One of 20 curated NLACP statements and the reviewed spec | Candidate spec, schema and weaker-than-reviewed checks, and 20-sample evaluation with the shared policy | Local parser, OPA CLI |
| H2 arm 1: AI drafts Rego (implemented, not yet run) | Run `h2-pilot/arm1_llm_rego.py` | One curated or must-refuse statement, the input format, and the gate's environment (no reviewed spec, no labels) | Rego policy and the model's own tests, or a refusal; compile/test/contract results for each attempt; scores on the H1 samples and layer D | Claude API (Opus 5.5), OPA CLI with restricted capabilities |
| AI-assisted draft in production (future option) | Verified record is approved for drafting | Requirement record plus existing Rego and policy tests | Proposed control mapping, Rego diff, and test additions | Approved internal LLM service, retrieval over approved control docs, GitHub Copilot |
| Validate draft | AI proposal or reviewer edits are committed to a branch | Rego policy, tests, independently labeled scenarios, and diff | `opa check`/`opa test` results, labeled-scenario agreement, and unsafe acceptances; failures keep the draft out of the active bundle | OPA CLI, Conftest, GitHub Actions |
| Approve and activate | Tests pass; review requested | Source-to-policy traceability, code diff, and test report | Compliance approval and a versioned policy bundle, or requested revisions | GitHub PR review, GitLab approval rules, ServiceNow GRC |

Example requirement-update values:

| Point | Example value |
|---|---|
| Trigger | `source_update.detected`, candidate PCI DSS edition/erratum |
| Verified input | `requirement_id: PCI-DSS-1.3.1`, authoritative edition, exact clause text, applicability decision |
| Future AI draft output | Proposed Rego rule and positive/negative tests linked to the requirement record |
| Validation output | `opa check: pass`; `opa test: pass` (or failures and no merge) |
| Approval output | Compliance reviewer approval tied to the policy commit and source version |
| If not verified or approved | `status: pending`; the previously approved policy bundle remains active |

### Network-change CI/CD stages, triggers, sample inputs/outputs, and tools

Tools below are examples, not required selections. A real implementation
should choose compatible tools for its inventory, device platforms, and
approval process.

| Stage | Example trigger | Sample input | Sample output | Up to 3 illustrative tools |
|---|---|---|---|---|
| Intent source and pipeline start | Pull request opened or updated | Baseline intent or a separate exception-intent file | Commit/PR identifier and pipeline run | GitHub Actions, GitLab CI, Jenkins |
| Validate intent and exception metadata | Each proposed commit | Required fields, device scope, approver, `valid_from`, `expires_at` | Schema errors, or validated intent; expired/out-of-scope exception fails | JSON Schema, CUE, Pydantic |
| Resolve intent and render configs | Intent validation passes | Baseline intent + inventory + only matching active overlays | Per-device candidate config and diff; no overlay on unrelated devices | Jinja2, Ansible, Nornir |
| Parse and normalize candidate | Rendering completes | Candidate configs and device profiles | Normalized rule data or parser errors | pyATS/Genie, TTP, Batfish |
| Evaluate Rego policy | Candidate ready; PR update or scheduled expiry check | Normalized config + approved flows + exception metadata | `allow: true/false` and violation messages | OPA, Conftest |
| Route approval by risk | Policy passes | Diff, policy findings, exception scope and expiry | Routine change eligible for automation; exception/high-risk change awaits human approval | GitHub PR approvals, GitLab approval rules, ServiceNow Change |
| Deploy | Checks pass and required approval exists | Approved artifact and change reference | Device acknowledgements and deployment record | Ansible, Nornir, NAPALM |
| Verify and watch expiry/drift | Deployment completes; scheduled expiry/drift event | Live device state compared with intent and exception window | Verified result, drift finding, or blocked expired exception with a remediation task | Batfish, pyATS/Genie, scheduled CI workflow |

In the proposed full pipeline, `pull_request.synchronize` is a **trigger**,
not a Rego input. That runner would render and parse the candidate, then pass
structured input to OPA. OPA would return a decision for CI to use when
failing the check, requesting human approval, or continuing toward deployment.
The current H1 workflow is narrower: it checks existing synthetic inputs and
templates; it does not parse a pull request's candidate configuration.

The proposed values travel through the stages as follows:

| Point in the pipeline | Example value |
|---|---|
| Change trigger | `pull_request.synchronize`, PR `#184` |
| Policy input | `default_action: deny`; approved `DUMMY-FLOW-01`; candidate permit fields; optional `DUMMY-EXC-1042` scope and expiry |
| Routine policy output | `{"allow": true, "violations": []}` |
| Expired-exception policy output | `{"allow": false, "violations": ["DUMMY-EXC-1042 expired"]}` |
| CI action | Routine and low risk may proceed automatically; exception/high risk requires human approval; a policy failure blocks |
| Deployment/verification output | Device acknowledgement plus pass/drift result tied to the change reference |

The current repository implements a small H1 pilot and the H2 test harness:
active Rego driven by a reviewed spec file, Rego tests, hand-authored
normalized device samples, the H1 sample gate, four template-rendered CLI
examples, frozen H2 datasets (layers A, B, and D), the deterministic
phrase-parser baseline (H2 arm 3), and the arm 1 language-model pipeline,
which is built but has not been run against a real model. Arm 2 and the timed
human baseline (arm 4) are not built yet, and no generated policy or spec is
activated.
The repository does not yet contain a production
intent schema, a CLI parser/normalizer that feeds rendered artifacts back
into Rego, inventory integration, risk-based approval, device deployment, or
drift/expiry automation. The sample values are fixtures, not hard-coded
production policy: in a future implementation, flow values belong in
versioned intent data, templates render device syntax, and Rego checks general
rules over the normalized candidate and approval metadata.
