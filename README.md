# Continuous-Policy-as-Code

Research pilot for checking network changes to a cardholder data environment
(CDE) against PCI DSS v4.0.1 Requirement 1.3.1 with Open Policy Agent (OPA).
All data in this repository is dummy data: IP addresses come from the IPv6
documentation range `2001:db8::/32`, and names, IDs, and purposes are marked
`dummy`. These are synthetic demonstrations, not a PCI DSS assessment.

## What is here

| Path | Hypothesis | What it contains |
|---|---|---|
| [`h1-pilot/`](./h1-pilot/) | H1: block unsafe CDE inbound rules before deployment | A Rego policy driven by a reviewed spec, Rego tests, 20 paired CLI/JSON samples, and IPv6 ACL templates for Arista EOS and Cisco IOS-XE |
| [`h2-pilot/`](./h2-pilot/) | H2: translate a written requirement into tested Rego | Frozen datasets (layers A, B, and D), the phrase-parser baseline (arm 3), and the language-model pipeline (arm 1, built but not yet run) |
| [`VALIDATION_PLAN.md`](./VALIDATION_PLAN.md) | H1, H2, H3 | Hypotheses, metrics, arms, and current status |
| [`PCI_DSS_1.3_IMPLEMENTATION.md`](./PCI_DSS_1.3_IMPLEMENTATION.md) | H1, H2 | How 1.3.1 maps to the code, results, and the ideal and current workflows |
| [`playbook.md`](./playbook.md) | H1, H2 | Step-by-step instructions to run every check |
| [`pci-dss-section-1-3.md`](./pci-dss-section-1-3.md) | — | The source requirement text and the pilot's scope |

## Setup

Install the OPA CLI on macOS with Homebrew. Rego is OPA's policy language and
comes with the CLI. This workspace recommends the Open Policy Agent extension
for Rego editing in VS Code.

```sh
brew install opa
opa version
```

## Run the checks

```sh
# H1: policy tests and the 20-sample gate
opa test h1-pilot/*.rego h1-pilot/policy_spec.json -v
python3 h1-pilot/run_h1.py

# H1: optional template demonstration (needs Jinja2)
python3 -m pip install -r h1-pilot/requirements.txt
python3 h1-pilot/render_h1_samples.py

# H2: dataset and baseline checks (no API calls)
python3 -m unittest discover -s h2-pilot -p 'test_*.py' -v
python3 h2-pilot/run_h2.py
```

H2 arm 1 calls the Anthropic API, needs Python 3.10 or later and credentials,
and costs money to run; see [`playbook.md`](./playbook.md). Two GitHub Actions
workflows run the H1 and H2 checks on pull requests and on pushes to `main`.
