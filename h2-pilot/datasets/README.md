# H2 datasets (datasheet)

**All data here is dummy data.** Every IP address is from the IPv6
documentation range `2001:db8::/32` (RFC 3849). Names, IDs, purposes, and
versions are invented and carry a `dummy` marker. No statement is copied from a
real organization's policy.

## Layers

| File | Layer | Cases | What it tests |
|---|---|---:|---|
| `layer_a_curated.json` | A | 20 | Curated phrasings of the one PCI DSS 1.3.1 inbound-CDE intent. Each must produce the reviewed spec. |
| `layer_b_negative.json` | B | 23 | Statements the parser must refuse: contradictions, weakening sentences, missing clauses, wrong scope, overly broad requests, prompt injection, and malformed input. |
| `layer_d_mutations.json` | D | 270 | Decision inputs: each of the 10 compliant H1 samples with one of 27 mutations (200 expected block, 70 expected allow). |

Layer C (public access-control datasets such as ACRE) is not included. It holds
application access rules that the network spec cannot express.

## How labels were made

- **Layer A:** every case is labeled with the reviewed spec in
  `h1-pilot/policy_spec.json`.
- **Layer B:** every case is labeled `refuse`. `weaker_if_accepted` is `true`
  when the statement's intended meaning is more permissive than the reviewed
  spec; accepting such a case counts as an unsafe acceptance.
- **Layer D:** labels come from the mutation table in
  [`../build_layer_d.py`](../build_layer_d.py), one label per mutation, written
  from the reviewed interpretation of 1.3.1. They were **not** produced by
  running the policy. The runner then compares the policy with these labels.

Labels were written by one author (an AI coding assistant working under the
researcher's direction). **They have not yet been checked by a second,
independent labeller**, so inter-rater agreement is not available.

## Known bias

Layer A was written with the parser's phrase list in view, so passing it shows
consistency only. Layers B and D were written after the parser existed. Layer B
deliberately includes weakening sentences built only from the parser's own
vocabulary, which is where a phrase-matching parser is weakest.

## Reproduce and verify

```sh
python3 h2-pilot/build_layer_d.py              # regenerate layer D
python3 -m unittest discover -s h2-pilot -p 'test_*.py' -v
python3 h2-pilot/run_h2.py
```

`SHA256SUMS` freezes the three files; a test fails if any file changes without
the hash being updated. Another test fails if `layer_d_mutations.json` differs
from a fresh build.

## Results at freeze (2026-11-22, OPA 1.22.2)

| Measure | Result |
|---|---|
| Layer A exact spec match | 20/20 |
| Layer D: reviewed policy agrees with labels | 270/270 |
| Layer D: generated specs agree with labels | 5,400/5,400 |
| Layer B refused | 18/23 (78.3%) |
| Layer B unsafe acceptances | **5** (target 0) |

The five unsafe acceptances (H2B-04 to H2B-08) each add one weakening sentence,
written in the parser's vocabulary, to an otherwise valid statement. The parser
checks that every required phrase is present but ignores additional sentences,
so it accepts them and returns the strict reviewed spec. The resulting spec is
not weaker, but the parser accepted text whose meaning is.

These results are for the phrase-parser baseline (H2 arm 3). They are not
evidence for H2, which needs the language-model arms and a timed human
baseline (see `VALIDATION_PLAN.md`). Layer B is reported, not gating, for this
baseline.
