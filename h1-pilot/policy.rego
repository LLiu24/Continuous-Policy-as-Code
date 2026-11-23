package h1

import rego.v1

default valid_input := false

default allow := false

# Rule values come from the reviewed policy spec in data.spec
# (policy_spec.json). The policy refuses any spec weaker than the H1
# interpretation of PCI DSS 1.3.1 and fails closed when the spec is missing.
spec := data.spec

required_match_fields := {"source", "destination", "protocol", "destination_port"}

required_address_fields := {"source", "destination"}

known_platforms := {
	{"vendor": "Arista", "os": "EOS"},
	{"vendor": "Cisco", "os": "IOS-XE"},
}

default valid_spec := false

valid_spec if {
	is_object(spec)
	object.keys(spec) == {
		"control_id", "scope", "direction", "default_action",
		"exact_match_fields", "specific_address_fields",
		"require_business_purpose", "supported_platforms",
	}
	spec.control_id == "PCI-DSS-1.3.1"
	spec.scope == "CDE"
	spec.direction == "inbound"
	spec.default_action == "deny"
	is_array(spec.exact_match_fields)
	count(spec.exact_match_fields) == count({f | some f in spec.exact_match_fields})
	{f | some f in spec.exact_match_fields} == required_match_fields
	is_array(spec.specific_address_fields)
	count(spec.specific_address_fields) == count({f | some f in spec.specific_address_fields})
	{f | some f in spec.specific_address_fields} == required_address_fields
	spec.require_business_purpose == true
	is_array(spec.supported_platforms)
	count(spec.supported_platforms) > 0
	count(spec.supported_platforms) == count({p | some p in spec.supported_platforms})
	every platform in spec.supported_platforms {
		platform in known_platforms
	}
}

valid_device if {
	is_object(input.device)
	is_string(input.device.version)
	input.device.version != ""
	some platform in spec.supported_platforms
	input.device.vendor == platform.vendor
	input.device.os == platform.os
}

valid_flow(flow) if {
	is_object(flow)
	is_string(flow.id)
	flow.id != ""
	every field in spec.exact_match_fields {
		is_specific(flow[field])
	}
	every field in spec.specific_address_fields {
		is_canonical_address(flow[field])
	}
	is_string(flow.business_purpose)
	flow.business_purpose != ""
}

valid_rule(rule) if {
	is_object(rule)
	is_string(rule.name)
	rule.name != ""
	is_string(rule.source)
	is_string(rule.destination)
	is_string(rule.protocol)
	is_string(rule.destination_port)
	rule.action in {"permit", "deny"}
}

is_specific(value) if {
	is_string(value)
	value != ""
	lower(value) != "any"
	value != "*"
	value != "0.0.0.0/0"
	value != "::/0"
}

is_canonical_address(value) if {
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_merge([value]) == {value}
}

is_canonical_address(value) if {
	is_string(value)
	not contains(value, "/")
	cidr := sprintf("%s/32", [value])
	net.cidr_is_valid(cidr)
	net.cidr_merge([cidr]) == {cidr}
}

is_canonical_address(value) if {
	is_string(value)
	not contains(value, "/")
	cidr := sprintf("%s/128", [value])
	net.cidr_is_valid(cidr)
	net.cidr_merge([cidr]) == {cidr}
}

valid_input if {
	valid_spec
	is_object(input)
	valid_device
	is_object(input.cde_ingress)
	is_string(input.cde_ingress.default_action)
	is_array(input.cde_ingress.approved_flows)
	is_array(input.cde_ingress.rules)
	every flow in input.cde_ingress.approved_flows {
		valid_flow(flow)
	}
	every rule in input.cde_ingress.rules {
		valid_rule(rule)
	}
}

approved_flow_matches(rule) if {
	some flow in input.cde_ingress.approved_flows
	flow.id == rule.approval_id
	every field in spec.exact_match_fields {
		flow[field] == rule[field]
	}
}

deny contains "Policy spec is missing, malformed, or weaker than the reviewed baseline" if {
	not valid_spec
}

deny contains "Normalized input is missing required fields or contains unsupported values" if {
	valid_spec
	not valid_input
}

deny contains "CDE inbound traffic must default to deny" if {
	valid_input
	input.cde_ingress.default_action != "deny"
}

deny contains msg if {
	valid_input
	some rule in input.cde_ingress.rules
	rule.action == "permit"
	not approved_flow_matches(rule)

	msg := sprintf("Inbound permit rule %q does not exactly match an approved, scoped flow", [rule.name])
}

allow if {
	valid_input
	count(deny) == 0
}

decision := {
	"allow": allow,
	"valid_input": valid_input,
	"valid_spec": valid_spec,
	"violations": sort(deny),
}
