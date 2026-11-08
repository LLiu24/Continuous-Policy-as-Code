package h1_test

import rego.v1

test_scoped_cde_ingress_is_allowed if {
	data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"firewall_rules": [{
			"name": "scoped-https",
			"direction": "inbound",
			"destination_zone": "CDE",
			"source": "198.51.100.0/24",
			"action": "permit",
		}],
	}
}

test_unrestricted_cde_ingress_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"firewall_rules": [{
			"name": "wide-open",
			"direction": "inbound",
			"destination_zone": "CDE",
			"source": "0.0.0.0/0",
			"action": "permit",
		}],
	}
}

test_missing_rules_are_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
	}
}
