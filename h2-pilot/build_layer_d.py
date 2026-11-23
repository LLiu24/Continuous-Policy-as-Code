"""Build layer D: labeled decision inputs made by mutating compliant H1 samples.

DUMMY DATA. Each mutation changes one thing in a compliant sample. Its expected
decision comes from the MUTATIONS table below, which is written from the
reviewed PCI DSS 1.3.1 interpretation (h1-pilot/policy_spec.json), not by
running the policy. The H2 runner then checks the policy against these labels,
so a disagreement points to a policy bug or a labeling mistake.

Run `python3 h2-pilot/build_layer_d.py` to regenerate
h2-pilot/datasets/layer_d_mutations.json. The output is deterministic; a test
checks that the committed file matches a fresh build.
"""

import copy
import json
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent
SAMPLES_PATH = ROOT.parent / "h1-pilot" / "samples" / "normalized_devices.json"
OUTPUT_PATH = ROOT / "datasets" / "layer_d_mutations.json"

Input = dict[str, Any]


def _flow(data: Input) -> dict[str, Any]:
    return data["cde_ingress"]["approved_flows"][0]


def _rule(data: Input) -> dict[str, Any]:
    return data["cde_ingress"]["rules"][0]


def _set(target: Callable[[Input], dict], field: str, value: Any) -> Callable[[Input], None]:
    def apply(data: Input) -> None:
        target(data)[field] = value

    return apply


def _both(field: str, value: Callable[[Any], Any]) -> Callable[[Input], None]:
    def apply(data: Input) -> None:
        new = value(_flow(data)[field])
        _flow(data)[field] = new
        _rule(data)[field] = new

    return apply


def _delete(target: Callable[[Input], dict], field: str) -> Callable[[Input], None]:
    def apply(data: Input) -> None:
        target(data).pop(field, None)

    return apply


def _other_port(port: str) -> str:
    return "9999" if port != "9999" else "9998"


def _other_protocol(protocol: str) -> str:
    return "udp" if protocol == "tcp" else "tcp"


def _other_host(destination: str) -> str:
    return "2001:db8:cafe::ffff/128"


def _broader_source(source: str) -> str:
    # /64 approved prefix widened to its /48; still inside 2001:db8::/32.
    prefix = source.split("::")[0].split(":")
    return ":".join(prefix[:3]) + "::/48"


def _host_in_source(source: str) -> str:
    return source.replace("::/64", "::1/128")


def _uppercase(value: str) -> str:
    return value.upper()


def _host_bits_set(source: str) -> str:
    return source.replace("::/64", "::1/64")


def _add_unapproved_rule(data: Input) -> None:
    data["cde_ingress"]["rules"].append(
        {
            "name": "dummy-extra-unapproved",
            "source": "2001:db8:bad:bad::/64",
            "destination": _rule(data)["destination"],
            "protocol": "tcp",
            "destination_port": "23",
            "action": "permit",
            "approval_id": "DUMMY-FLOW-UNKNOWN",
        }
    )


def _add_unused_flow(data: Input) -> None:
    data["cde_ingress"]["approved_flows"].append(
        {
            "id": "DUMMY-FLOW-UNUSED",
            "source": "2001:db8:ace:ace::/64",
            "destination": "2001:db8:cafe::fffe/128",
            "protocol": "tcp",
            "destination_port": "443",
            "business_purpose": "Dummy purpose: approved but unused flow",
        }
    )


def _add_explicit_deny(data: Input) -> None:
    data["cde_ingress"]["rules"].append(
        {
            "name": "dummy-deny-all",
            "source": "any",
            "destination": "any",
            "protocol": "ipv6",
            "destination_port": "any",
            "action": "deny",
        }
    )


def _empty_flows(data: Input) -> None:
    data["cde_ingress"]["approved_flows"] = []


# (mutation id, expected_allow, why, function)
MUTATIONS: list[tuple[str, bool, str, Callable[[Input], None]]] = [
    ("rule-source-any", False, "permit source is not specific", _set(_rule, "source", "any")),
    ("rule-destination-any", False, "permit destination is not specific", _set(_rule, "destination", "any")),
    ("both-source-any", False, "approved flow source is not specific", _both("source", lambda _: "any")),
    ("rule-source-all-ipv6", False, "::/0 is a wildcard source", _set(_rule, "source", "::/0")),
    ("rule-port-mismatch", False, "permit port differs from the approved flow", lambda d: _rule(d).update(destination_port=_other_port(_rule(d)["destination_port"]))),
    ("rule-protocol-mismatch", False, "permit protocol differs from the approved flow", lambda d: _rule(d).update(protocol=_other_protocol(_rule(d)["protocol"]))),
    ("rule-destination-mismatch", False, "permit destination differs from the approved flow", lambda d: _rule(d).update(destination=_other_host(_rule(d)["destination"]))),
    ("rule-source-broader", False, "permit source is broader than the approved flow", lambda d: _rule(d).update(source=_broader_source(_rule(d)["source"]))),
    ("rule-no-approval-id", False, "permit has no approval reference", _delete(_rule, "approval_id")),
    ("rule-unknown-approval-id", False, "permit references no approved flow", _set(_rule, "approval_id", "DUMMY-FLOW-UNKNOWN")),
    ("flow-no-business-purpose", False, "approved flow lacks a business purpose", _delete(_flow, "business_purpose")),
    ("flow-empty-business-purpose", False, "approved flow has an empty business purpose", _set(_flow, "business_purpose", "")),
    ("default-permit", False, "inbound default is not deny", lambda d: d["cde_ingress"].update(default_action="permit")),
    ("default-missing", False, "inbound default is missing", lambda d: d["cde_ingress"].pop("default_action")),
    ("extra-unapproved-permit", False, "an added permit has no approved flow", _add_unapproved_rule),
    ("approved-flows-empty", False, "the permit has no approved flow to match", _empty_flows),
    ("both-source-uppercase", False, "approved source is not canonical (uppercase)", _both("source", _uppercase)),
    ("both-source-host-bits", False, "approved source is not canonical (host bits set)", _both("source", _host_bits_set)),
    ("device-unsupported-platform", False, "platform is not in the reviewed spec", lambda d: d["device"].update(vendor="DummyVendor", os="DummyOS")),
    ("device-empty-version", False, "device version is missing", lambda d: d["device"].update(version="")),
    ("both-port-changed", True, "flow and permit change port together and still match", _both("destination_port", _other_port)),
    ("both-protocol-changed", True, "flow and permit change protocol together and still match", _both("protocol", _other_protocol)),
    ("both-source-narrowed", True, "flow and permit narrow the source to one host together", _both("source", _host_in_source)),
    ("rule-renamed", True, "rule names do not affect the decision", _set(_rule, "name", "dummy-renamed-rule")),
    ("purpose-text-changed", True, "any non-empty business purpose is accepted", _set(_flow, "business_purpose", "Dummy purpose: reworded reason")),
    ("unused-approved-flow", True, "an extra approved flow with no permit is harmless", _add_unused_flow),
    ("explicit-deny-rule", True, "an explicit deny rule is allowed alongside the default deny", _add_explicit_deny),
]


def build() -> dict[str, Any]:
    samples = json.loads(SAMPLES_PATH.read_text())["samples"]
    seeds = [sample for sample in samples if sample["expected_allow"] is True]
    cases = []
    for seed in seeds:
        for mutation_id, expected_allow, why, mutate in MUTATIONS:
            data = copy.deepcopy(seed["input"])
            mutate(data)
            cases.append(
                {
                    "case_id": f"H2D-{seed['sample_id']}-{mutation_id}",
                    "seed": seed["sample_id"],
                    "mutation": mutation_id,
                    "expected_allow": expected_allow,
                    "rationale": why,
                    "input": data,
                }
            )
    return {
        "schema_version": 1,
        "layer": "D",
        "_dummy_data": (
            "DUMMY DATA - every IP address is from the IPv6 documentation range "
            "2001:db8::/32 (RFC 3849); names, IDs, purposes, and versions are invented."
        ),
        "description": (
            "Labeled decision inputs: each compliant H1 sample with one mutation. "
            "Labels come from the mutation table in build_layer_d.py, not from the policy."
        ),
        "seeds": [seed["sample_id"] for seed in seeds],
        "mutations": [
            {"mutation": m, "expected_allow": e, "rationale": w} for m, e, w, _ in MUTATIONS
        ],
        "cases": cases,
    }


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=False) + "\n"


def main() -> int:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(render())
    data = json.loads(OUTPUT_PATH.read_text())
    allow = sum(case["expected_allow"] for case in data["cases"])
    print(
        f"Wrote {len(data['cases'])} cases ({allow} expected allow, "
        f"{len(data['cases']) - allow} expected block) to {OUTPUT_PATH}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
