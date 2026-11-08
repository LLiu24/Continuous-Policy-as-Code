package h1

import rego.v1

default valid_input := false
default allow := false

valid_input if {
	is_object(input)
	is_object(input.device)
	input.device.vendor == "Arista"
	input.device.os == "EOS"
	input.device.version == "4.33.5M"
	is_array(input.firewall_rules)

	every rule in input.firewall_rules {
		is_object(rule)
		rule.direction in {"inbound", "outbound"}
		rule.destination_zone in {"CDE", "DMZ", "INTERNAL"}
		is_string(rule.source)
		rule.action in {"permit", "deny"}
	}
}

deny contains msg if {
	valid_input
	some rule in input.firewall_rules
	rule.direction == "inbound"
	rule.destination_zone == "CDE"
	rule.action == "permit"
	rule.source in {"any", "0.0.0.0/0"}

	msg := sprintf(
		"Unrestricted inbound permit to CDE from %s (rule %s)",
		[rule.source, object.get(rule, "name", "<unnamed>")],
	)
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
