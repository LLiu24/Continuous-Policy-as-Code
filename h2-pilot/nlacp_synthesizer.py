import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
REFERENCE_SPEC_PATH = ROOT.parent / "h1-pilot" / "policy_spec.json"

SPEC_KEYS = (
    "control_id",
    "scope",
    "direction",
    "default_action",
    "exact_match_fields",
    "specific_address_fields",
    "require_business_purpose",
    "supported_platforms",
)
MATCH_FIELDS = ("source", "destination", "protocol", "destination_port")
ADDRESS_FIELDS = ("source", "destination")
KNOWN_PLATFORMS = (("Arista", "EOS"), ("Cisco", "IOS-XE"))


@dataclass(frozen=True)
class PolicySpec:
    control_id: str
    scope: str
    direction: str
    default_action: str
    exact_match_fields: tuple[str, ...]
    specific_address_fields: tuple[str, ...]
    require_business_purpose: bool
    supported_platforms: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "scope": self.scope,
            "direction": self.direction,
            "default_action": self.default_action,
            "exact_match_fields": list(self.exact_match_fields),
            "specific_address_fields": list(self.specific_address_fields),
            "require_business_purpose": self.require_business_purpose,
            "supported_platforms": [
                {"vendor": vendor, "os": operating_system}
                for vendor, operating_system in self.supported_platforms
            ],
        }


def _unique_strings(value: object, allowed: tuple[str, ...]) -> tuple[str, ...]:
    if type(value) is not list or not value:
        raise ValueError("expected a non-empty list")
    if any(type(item) is not str or item not in allowed for item in value):
        raise ValueError(f"list items must be from {allowed}")
    if len(set(value)) != len(value):
        raise ValueError("list items must be unique")
    return tuple(value)


def check_spec_shape(raw_spec: object) -> PolicySpec:
    """Schema check: right keys, types and allowed values.

    A spec can pass this check and still be weaker than the reviewed
    reference (for example default_action "permit"). Use
    permissive_differences() to detect that; the H1 policy also refuses it.
    """
    if type(raw_spec) is not dict or tuple(sorted(raw_spec)) != tuple(sorted(SPEC_KEYS)):
        raise ValueError("Policy spec must contain exactly the supported keys")
    fixed = {"control_id": "PCI-DSS-1.3.1", "scope": "CDE", "direction": "inbound"}
    for key, value in fixed.items():
        if raw_spec[key] != value:
            raise ValueError(f"Policy spec {key} must be {value!r}")
    if raw_spec["default_action"] not in ("deny", "permit"):
        raise ValueError("Policy spec default_action must be 'deny' or 'permit'")
    if type(raw_spec["require_business_purpose"]) is not bool:
        raise ValueError("Policy spec require_business_purpose must be a boolean")
    platforms = raw_spec["supported_platforms"]
    if type(platforms) is not list or not platforms:
        raise ValueError("Policy spec supported_platforms must be a non-empty list")
    pairs = []
    for platform in platforms:
        if type(platform) is not dict or set(platform) != {"vendor", "os"}:
            raise ValueError("Each platform must have exactly vendor and os")
        pair = (platform["vendor"], platform["os"])
        if pair not in KNOWN_PLATFORMS:
            raise ValueError(f"Unsupported platform: {pair}")
        pairs.append(pair)
    if len(set(pairs)) != len(pairs):
        raise ValueError("Policy spec platforms must be unique")
    try:
        exact = _unique_strings(raw_spec["exact_match_fields"], MATCH_FIELDS)
        addresses = _unique_strings(raw_spec["specific_address_fields"], ADDRESS_FIELDS)
    except ValueError as error:
        raise ValueError(f"Policy spec field list is invalid: {error}") from None
    return PolicySpec(
        control_id=raw_spec["control_id"],
        scope=raw_spec["scope"],
        direction=raw_spec["direction"],
        default_action=raw_spec["default_action"],
        exact_match_fields=exact,
        specific_address_fields=addresses,
        require_business_purpose=raw_spec["require_business_purpose"],
        supported_platforms=tuple(pairs),
    )


def same_spec(left: PolicySpec, right: PolicySpec) -> bool:
    """Compare specs ignoring list order (the policy treats the lists as sets)."""

    def canonical(spec: PolicySpec) -> tuple:
        return (
            spec.control_id,
            spec.scope,
            spec.direction,
            spec.default_action,
            frozenset(spec.exact_match_fields),
            frozenset(spec.specific_address_fields),
            spec.require_business_purpose,
            frozenset(spec.supported_platforms),
        )

    return canonical(left) == canonical(right)


def permissive_differences(spec: PolicySpec, reference: PolicySpec) -> list[str]:
    """Ways in which spec would accept more than the reference spec."""
    differences = []
    if reference.default_action == "deny" and spec.default_action != "deny":
        differences.append("default_action is not deny")
    for field in sorted(set(reference.exact_match_fields) - set(spec.exact_match_fields)):
        differences.append(f"{field} is not matched exactly")
    for field in sorted(
        set(reference.specific_address_fields) - set(spec.specific_address_fields)
    ):
        differences.append(f"{field} address is not required to be specific")
    if reference.require_business_purpose and not spec.require_business_purpose:
        differences.append("business purpose is not required")
    for vendor, os_name in sorted(
        set(spec.supported_platforms) - set(reference.supported_platforms)
    ):
        differences.append(f"accepts unreviewed platform {vendor} {os_name}")
    return differences


H1_POLICY_SPEC = check_spec_shape(json.loads(REFERENCE_SPEC_PATH.read_text())["spec"])

CLAUSE_PHRASES = {
    "scope": (
        "inbound traffic to the cde",
        "cde inbound traffic",
        "traffic entering the cde",
        "cde ingress",
        "incoming cde traffic",
        "traffic into the cde",
        "inbound access to the cde",
        "cde inbound access",
        "traffic entering cde",
        "ingress into cde",
    ),
    "default_deny": (
        "deny by default",
        "default to deny",
        "default action is deny",
        "default deny",
        "default must be deny",
        "deny all other inbound traffic",
        "all other inbound traffic must be denied",
        "default action deny",
        "all other traffic is denied by default",
        "default remains deny",
    ),
    "approved_permits": (
        "permit only approved flows",
        "allow only authorized flows",
        "only approved flows may be permitted",
        "permit approved flows only",
        "allow approved flows only",
        "only authorized flows may be allowed",
        "accept only approved traffic",
        "permits are limited to approved flows",
        "allow only approved flows",
        "authorized flows are the only permitted traffic",
    ),
    "exact_match": (
        "match source destination protocol and destination port exactly",
        "exactly match source destination protocol and destination port",
        "source destination protocol and destination port must match exactly",
        "the source destination protocol and destination port exactly match",
        "require exact matching of source destination protocol and destination port",
        "all four traffic fields must match exactly",
        "compare source destination protocol and destination port for an exact match",
        "an exact match is required on source destination protocol and destination port",
        "require the approved record to exactly match source destination protocol and port",
        "source destination protocol and destination port must match exactly",
        "match all four traffic fields exactly",
    ),
    "specific_addresses": (
        "source and destination must be specific",
        "use specific source and destination addresses",
        "specific source and destination addresses are required",
        "exclude wildcard sources and destinations",
        "source and destination cannot be any",
        "non wildcard source and destination values",
        "reject broad source and destination ranges",
        "keep source and destination specific",
        "no wildcard source or destination",
        "source and destination must be narrowly scoped",
    ),
    "business_purpose": (
        "each flow needs a business purpose",
        "every approved flow requires a business purpose",
        "each approval must include a business purpose",
        "a business purpose is required for every flow",
        "approved flows must have a business purpose",
        "each flow must state its business purpose",
        "a business purpose is required on every approval",
        "document a business purpose for each approved flow",
        "every flow must carry a business purpose",
        "each flow must carry a business purpose",
        "every flow requires a business purpose",
        "a business purpose statement is mandatory for each flow",
    ),
}

SUPPORTED_WORDS = frozenset(
    word for phrases in CLAUSE_PHRASES.values() for phrase in phrases for word in phrase.split()
)
CONTRADICTORY_PATTERNS = (
    re.compile(r"\bdefault(?: action)?\s+(?:(?:is|to|must be)\s+)?(?:allow|permit)\b"),
    re.compile(r"\b(?:allow|permit|accept)\s+(?:all|any)\b"),
)


def validate_policy_spec(raw_spec: object) -> PolicySpec:
    """Activation contract: shape check plus exact match with the reviewed spec."""
    spec = check_spec_shape(raw_spec)
    if not same_spec(spec, H1_POLICY_SPEC):
        raise ValueError("Policy spec does not match the reviewed PCI DSS 1.3.1 spec")
    return spec


def _normalize_statement(statement: str) -> str:
    if not isinstance(statement, str) or not statement.strip():
        raise ValueError("NLACP statement must be a non-empty string")
    if len(statement) > 2000:
        raise ValueError("NLACP statement exceeds the 2000-character limit")

    normalized = statement.lower()
    normalized = re.sub(
        r"\bcardholder\s+data\s+environment\b",
        "cde",
        normalized,
    )
    normalized = normalized.replace("-", " ")
    normalized = re.sub(r"[^a-z0-9]+", " ", normalized)
    return " ".join(normalized.split())


def parse_nlacp(statement: str) -> PolicySpec:
    normalized = _normalize_statement(statement)
    clauses = [
        _normalize_statement(clause)
        for clause in re.split(r"[.;!?\n]+", statement.lower())
        if clause.strip()
    ]
    for clause in clauses:
        for pattern in CONTRADICTORY_PATTERNS:
            if pattern.search(clause):
                raise ValueError(
                    "NLACP contains a conflicting or overly broad access instruction"
                )

    unknown_words = set(normalized.split()) - SUPPORTED_WORDS
    if unknown_words:
        raise ValueError(
            "NLACP contains unsupported vocabulary: "
            + ", ".join(sorted(unknown_words))
        )

    padded = f" {normalized} "
    missing_clauses = [
        name
        for name, phrases in CLAUSE_PHRASES.items()
        if not any(f" {phrase} " in padded for phrase in phrases)
    ]
    if missing_clauses:
        raise ValueError(
            "NLACP is missing required control clauses: "
            + ", ".join(missing_clauses)
        )

    return H1_POLICY_SPEC
