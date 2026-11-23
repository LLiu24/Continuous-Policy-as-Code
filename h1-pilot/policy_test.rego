# DUMMY DATA - every IP address is from the IPv6 documentation range 2001:db8::/32;
# names, IDs, purposes, and versions are invented.
package h1_test

import rego.v1

test_approved_scoped_cde_ingress_is_allowed if {
	data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "0.0.0-dummy"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "DUMMY-CDE-HTTPS",
				"source": "2001:db8:dead:beef::/64",
				"destination": "2001:db8:cafe::10/128",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Dummy purpose: approved application HTTPS access",
			}],
			"rules": [{
				"name": "dummy-scoped-https",
				"source": "2001:db8:dead:beef::/64",
				"destination": "2001:db8:cafe::10/128",
				"protocol": "tcp",
				"destination_port": "443",
				"action": "permit",
				"approval_id": "DUMMY-CDE-HTTPS",
			}],
		},
	}
}

test_unapproved_cde_ingress_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "0.0.0-dummy"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "DUMMY-CDE-HTTPS",
				"source": "2001:db8:dead:beef::/64",
				"destination": "2001:db8:cafe::10/128",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Dummy purpose: approved application HTTPS access",
			}],
			"rules": [{
				"name": "dummy-wide-open",
				"source": "any",
				"destination": "2001:db8:cafe::10/128",
				"protocol": "tcp",
				"destination_port": "443",
				"action": "permit",
				"approval_id": "DUMMY-CDE-HTTPS",
			}],
		},
	}
}

test_permit_without_deny_default_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "0.0.0-dummy"},
		"cde_ingress": {
			"default_action": "permit",
			"approved_flows": [],
			"rules": [],
		},
	}
}

test_incomplete_input_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Cisco", "os": "IOS-XE", "version": "0.0.0-dummy"},
	}
}

test_noncanonical_ipv4_wildcard_cidr_is_denied if {
	not data.h1.valid_input with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "0.0.0-dummy"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "DUMMY-CDE-ANY",
				"source": "0.0.0.0/00",
				"destination": "2001:db8:cafe::10/128",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Dummy purpose: approved application HTTPS access",
			}],
			"rules": [],
		},
	}
}

test_noncanonical_ipv6_wildcard_cidr_is_denied if {
	not data.h1.valid_input with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "0.0.0-dummy"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "DUMMY-CDE-ANY",
				"source": "2001:db8:dead:beef::/64",
				"destination": "::/00",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Dummy purpose: approved application HTTPS access",
			}],
			"rules": [],
		},
	}
}

compliant_input := {
	"device": {"vendor": "Cisco", "os": "IOS-XE", "version": "0.0.0-dummy"},
	"cde_ingress": {
		"default_action": "deny",
		"approved_flows": [{
			"id": "DUMMY-CDE-HTTPS",
			"source": "2001:db8:dead:beef::/64",
			"destination": "2001:db8:cafe::10/128",
			"protocol": "tcp",
			"destination_port": "443",
			"business_purpose": "Dummy purpose: approved application HTTPS access",
		}],
		"rules": [{
			"name": "dummy-scoped-https",
			"source": "2001:db8:dead:beef::/64",
			"destination": "2001:db8:cafe::10/128",
			"protocol": "tcp",
			"destination_port": "443",
			"action": "permit",
			"approval_id": "DUMMY-CDE-HTTPS",
		}],
	},
}

test_compliant_input_is_allowed_with_reviewed_spec if {
	data.h1.allow with input as compliant_input
}

test_missing_spec_fails_closed if {
	not data.h1.allow with input as compliant_input with data.spec as null
	not data.h1.valid_spec with data.spec as null
}

test_spec_with_permit_default_is_refused if {
	weakened := object.union(data.spec, {"default_action": "permit"})
	not data.h1.allow with input as compliant_input with data.spec as weakened
}

test_spec_without_exact_port_match_is_refused if {
	weakened := object.union(data.spec, {"exact_match_fields": ["source", "destination", "protocol"]})
	not data.h1.allow with input as compliant_input with data.spec as weakened
}

test_spec_without_business_purpose_is_refused if {
	weakened := object.union(data.spec, {"require_business_purpose": false})
	not data.h1.allow with input as compliant_input with data.spec as weakened
}

test_spec_with_unknown_field_is_refused if {
	extended := object.union(data.spec, {"allow_any_source": true})
	not data.h1.allow with input as compliant_input with data.spec as extended
}

test_spec_platform_list_limits_devices if {
	arista_only := object.union(data.spec, {"supported_platforms": [{"vendor": "Arista", "os": "EOS"}]})
	not data.h1.allow with input as compliant_input with data.spec as arista_only
}
