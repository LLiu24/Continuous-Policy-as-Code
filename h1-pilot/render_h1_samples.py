import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Mapping

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from run_h1 import evaluate


ROOT = Path(__file__).resolve().parent
SAMPLE_IDS = ("EOS-01", "EOS-06", "IOSXE-01", "IOSXE-06")


def _ipv4_network(value: str) -> ipaddress.IPv4Network:
    if value.lower() == "any":
        raise ValueError("'any' does not represent a network prefix")

    network = ipaddress.ip_network(value, strict=True)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(f"Only IPv4 sample addresses are supported: {value}")
    if "/" in value and str(network) != value:
        raise ValueError(f"CIDR must use canonical notation: {value}")
    return network


def eos_address(value: str) -> str:
    if value.lower() == "any":
        return "any"

    network = _ipv4_network(value)
    if network.prefixlen == 32:
        return f"host {network.network_address}"
    return str(network)


def iosxe_address(value: str) -> str:
    if value.lower() == "any":
        return "any"

    network = _ipv4_network(value)
    if network.prefixlen == 32:
        return f"host {network.network_address}"
    return f"{network.network_address} {network.hostmask}"


def create_environment() -> Environment:
    environment = Environment(
        loader=FileSystemLoader(str(ROOT / "templates")),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    environment.filters["eos_address"] = eos_address
    environment.filters["iosxe_address"] = iosxe_address
    return environment


def load_selected_samples() -> dict[str, dict[str, Any]]:
    manifest = json.loads((ROOT / "manifest.json").read_text())
    corpus_path = ROOT / manifest["sample_corpus"]
    corpus = json.loads(corpus_path.read_text())["samples"]
    selected = {
        sample["sample_id"]: sample
        for sample in corpus
        if sample["sample_id"] in SAMPLE_IDS
    }
    missing = [sample_id for sample_id in SAMPLE_IDS if sample_id not in selected]
    if missing:
        raise ValueError(f"Missing selected samples: {', '.join(missing)}")
    return selected


def load_render_context() -> dict[str, dict[str, str]]:
    return json.loads((ROOT / "render_context.json").read_text())


def render_candidate(
    sample: Mapping[str, Any],
    render_context: Mapping[str, str],
    environment: Environment,
) -> str:
    device = sample["input"]["device"]
    if device["vendor"] == "Arista" and device["os"] == "EOS":
        template_name = "arista_eos_acl.j2"
    elif device["vendor"] == "Cisco" and device["os"] == "IOS-XE":
        template_name = "cisco_iosxe_acl.j2"
    else:
        raise ValueError(
            f"Unsupported sample platform: {device['vendor']} {device['os']}"
        )

    return environment.get_template(template_name).render(
        sample=sample, render_context=render_context
    )


def main() -> int:
    samples = load_selected_samples()
    render_contexts = load_render_context()
    environment = create_environment()
    passed = True

    for sample_id in SAMPLE_IDS:
        sample = samples[sample_id]
        if sample_id not in render_contexts:
            print(f"Missing render context for {sample_id}")
            return 1

        candidate = render_candidate(
            sample, render_contexts[sample_id], environment
        )
        expected_config = ROOT / "samples" / sample["source_config"]
        if not expected_config.is_file():
            print(f"Missing CLI fixture: {expected_config}")
            return 1
        fixture_matches = candidate == expected_config.read_text()

        actual_allow, detail = evaluate(
            json.dumps(sample["input"]), ROOT / "policy.rego"
        )
        expected_allow = sample["expected_allow"]
        case_passed = (
            fixture_matches
            and actual_allow is not None
            and actual_allow == expected_allow
        )
        passed &= case_passed

        print(
            f"\n--- {sample_id}: "
            f"expected {'ALLOW' if expected_allow else 'BLOCK'} ---"
        )
        print("Generated candidate config:")
        print(candidate, end="")
        print(
            "Matches CLI fixture: "
            f"{'yes' if fixture_matches else 'NO'}"
        )
        if actual_allow is None:
            print(f"OPA result: ERROR/BLOCK ({detail})")
        else:
            decision = "ALLOW" if actual_allow else "BLOCK"
            print(f"OPA result: {decision}")
            print(f"OPA decision detail: {detail}")
        print(f"Sample check: {'PASS' if case_passed else 'FAIL'}")

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
