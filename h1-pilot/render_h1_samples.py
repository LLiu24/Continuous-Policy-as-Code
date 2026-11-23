import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from run_h1 import evaluate


ROOT = Path(__file__).resolve().parent
SAMPLE_IDS = ("EOS-01", "EOS-06", "IOSXE-01", "IOSXE-06")
# RFC 3849 IPv6 documentation range: reserved for examples, never routed.
DOCUMENTATION_RANGE = ipaddress.IPv6Network("2001:db8::/32")


def _ipv6_network(value: str) -> ipaddress.IPv6Network:
    if value.lower() == "any":
        raise ValueError("'any' does not represent a network prefix")

    network = ipaddress.ip_network(value, strict=True)
    if not isinstance(network, ipaddress.IPv6Network):
        raise ValueError(f"Only IPv6 sample addresses are supported: {value}")
    if not network.subnet_of(DOCUMENTATION_RANGE):
        raise ValueError(f"Sample addresses must be in {DOCUMENTATION_RANGE}: {value}")
    if "/" not in value or str(network) != value:
        raise ValueError(f"Prefix must use canonical notation: {value}")
    return network


def _address(value: str) -> str:
    if value.lower() == "any":
        return "any"

    network = _ipv6_network(value)
    if network.prefixlen == 128:
        return f"host {network.network_address}"
    return str(network)


# EOS and IOS-XE write IPv6 ACL addresses the same way (prefix or "host").
# IPv6 ACLs use prefix lengths, so IOS-XE needs no wildcard-mask conversion.
def eos_address(value: str) -> str:
    return _address(value)


def iosxe_address(value: str) -> str:
    return _address(value)


RENDERABLE_PROTOCOLS = ("tcp", "udp")


def check_renderable(cde_ingress: Mapping[str, Any]) -> None:
    """Refuse input the ACL templates cannot render faithfully.

    The templates write one "permit <protocol> <src> <dst> eq <port>" line per
    rule and a final "deny ip any any". Anything else would be dropped or
    rendered as invalid CLI, so the device config would not match what the
    policy evaluated. Refusing is the fail-closed choice.
    """
    if cde_ingress.get("default_action") != "deny":
        raise ValueError(
            "Cannot render: default_action must be 'deny' "
            f"(got {cde_ingress.get('default_action')!r}); the templates "
            "always end with a deny line"
        )
    rules = cde_ingress.get("rules")
    if not isinstance(rules, list):
        raise ValueError("Cannot render: rules must be a list")
    for rule in rules:
        name = rule.get("name", "<unnamed>") if isinstance(rule, dict) else "<invalid>"
        if not isinstance(rule, dict):
            raise ValueError("Cannot render: each rule must be an object")
        if rule.get("action") != "permit":
            raise ValueError(
                f"Cannot render rule {name!r}: only permit rules are supported; "
                "an explicit deny would be silently dropped"
            )
        if rule.get("protocol") not in RENDERABLE_PROTOCOLS:
            raise ValueError(
                f"Cannot render rule {name!r}: protocol must be tcp or udp "
                f"(got {rule.get('protocol')!r})"
            )
        port = rule.get("destination_port")
        if not (
            isinstance(port, str)
            and port.isascii()
            and port.isdigit()
            and str(int(port)) == port
            and 1 <= int(port) <= 65535
        ):
            raise ValueError(
                f"Cannot render rule {name!r}: destination_port must be one "
                f"port number from 1 to 65535 (got {port!r})"
            )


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


# Render values go straight into device CLI; a newline or space could add or
# change config lines, so each value must match a narrow pattern.
RENDER_VALUE_PATTERNS = {
    "hostname": re.compile(r"[a-z0-9][a-z0-9-]{0,62}"),
    "acl_name": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}"),
    "interface": re.compile(r"(Ethernet|GigabitEthernet)[0-9]+(/[0-9]+){0,2}"),
}


def check_render_context(context: Mapping[str, str]) -> None:
    if set(context) != set(RENDER_VALUE_PATTERNS):
        raise ValueError(f"Render context must have exactly {sorted(RENDER_VALUE_PATTERNS)}")
    for field, pattern in RENDER_VALUE_PATTERNS.items():
        value = context[field]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"Unsafe render context {field}: {value!r}")


def load_render_context() -> dict[str, dict[str, str]]:
    contexts = json.loads((ROOT / "render_context.json").read_text())
    for context in contexts.values():
        check_render_context(context)
    return contexts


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

    check_render_context(render_context)
    check_renderable(sample["input"]["cde_ingress"])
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
            json.dumps(sample["input"])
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
