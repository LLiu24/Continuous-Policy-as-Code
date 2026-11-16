package h1_test

import rego.v1

test_approved_scoped_cde_ingress_is_allowed if {
	data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "CDE-HTTPS",
				"source": "198.51.100.0/24",
				"destination": "10.20.0.10/32",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Approved application HTTPS access",
			}],
			"rules": [{
				"name": "scoped-https",
				"source": "198.51.100.0/24",
				"destination": "10.20.0.10/32",
				"protocol": "tcp",
				"destination_port": "443",
				"action": "permit",
				"approval_id": "CDE-HTTPS",
			}],
		},
	}
}

test_unapproved_cde_ingress_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "CDE-HTTPS",
				"source": "198.51.100.0/24",
				"destination": "10.20.0.10/32",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Approved application HTTPS access",
			}],
			"rules": [{
				"name": "wide-open",
				"source": "any",
				"destination": "10.20.0.10/32",
				"protocol": "tcp",
				"destination_port": "443",
				"action": "permit",
				"approval_id": "CDE-HTTPS",
			}],
		},
	}
}

test_permit_without_deny_default_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"cde_ingress": {
			"default_action": "permit",
			"approved_flows": [],
			"rules": [],
		},
	}
}

test_incomplete_input_is_denied if {
	not data.h1.allow with input as {
		"device": {"vendor": "Cisco", "os": "IOS-XE", "version": "17.9"},
	}
}

test_noncanonical_ipv4_wildcard_cidr_is_denied if {
	not data.h1.valid_input with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "CDE-ANY",
				"source": "0.0.0.0/00",
				"destination": "10.20.0.10/32",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Approved application HTTPS access",
			}],
			"rules": [],
		},
	}
}

test_noncanonical_ipv6_wildcard_cidr_is_denied if {
	not data.h1.valid_input with input as {
		"device": {"vendor": "Arista", "os": "EOS", "version": "4.33.5M"},
		"cde_ingress": {
			"default_action": "deny",
			"approved_flows": [{
				"id": "CDE-ANY",
				"source": "198.51.100.0/24",
				"destination": "::/00",
				"protocol": "tcp",
				"destination_port": "443",
				"business_purpose": "Approved application HTTPS access",
			}],
			"rules": [],
		},
	}
}
