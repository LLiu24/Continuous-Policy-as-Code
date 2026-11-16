package h1

import rego.v1

default valid_input := false
default allow := false

valid_device if {
	is_object(input.device)
	is_string(input.device.version)
	input.device.version != ""
	input.device.vendor == "Arista"
	input.device.os == "EOS"
}

valid_device if {
	is_object(input.device)
	is_string(input.device.version)
	input.device.version != ""
	input.device.vendor == "Cisco"
	input.device.os == "IOS-XE"
}

valid_flow(flow) if {
	is_object(flow)
	is_string(flow.id)
	flow.id != ""
	is_specific(flow.source)
	is_specific(flow.destination)
	is_canonical_address(flow.source)
	is_canonical_address(flow.destination)
	is_specific(flow.protocol)
	is_specific(flow.destination_port)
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
	flow.source == rule.source
	flow.destination == rule.destination
	flow.protocol == rule.protocol
	flow.destination_port == rule.destination_port
}

deny contains "Normalized input is missing required fields or contains unsupported values" if {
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
	"violations": sort(deny),
}
