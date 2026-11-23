import copy
import ipaddress
import json
import re
import unittest

from render_h1_samples import (
    ROOT,
    SAMPLE_IDS,
    check_render_context,
    check_renderable,
    create_environment,
    eos_address,
    iosxe_address,
    load_render_context,
    load_selected_samples,
    render_candidate,
)


class RenderH1SamplesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.environment = create_environment()
        cls.samples = load_selected_samples()
        cls.render_contexts = load_render_context()

    def test_selected_templates_match_cli_fixtures(self) -> None:
        for sample_id in SAMPLE_IDS:
            with self.subTest(sample_id=sample_id):
                sample = self.samples[sample_id]
                candidate = render_candidate(
                    sample, self.render_contexts[sample_id], self.environment
                )
                fixture_path = ROOT / "samples" / sample["source_config"]
                self.assertEqual(candidate, fixture_path.read_text())

    def test_address_renderers_reject_noncanonical_or_non_dummy_addresses(self) -> None:
        addresses = (
            "2001:DB8:DEAD:BEEF::/64",  # uppercase is not canonical
            "2001:db8:dead:beef::1/64",  # host bits set
            "2001:db8:cafe::10",  # no prefix length
            "::/00",  # noncanonical wildcard
            "2001:4860::/32",  # real IPv6 space, outside 2001:db8::/32
            "198.51.100.0/24",  # IPv4 is not used by the samples
        )
        for renderer in (eos_address, iosxe_address):
            for address in addresses:
                with self.subTest(renderer=renderer.__name__, address=address):
                    with self.assertRaises(ValueError):
                        renderer(address)

    def test_address_renderers_format_prefixes_and_hosts(self) -> None:
        for renderer in (eos_address, iosxe_address):
            with self.subTest(renderer=renderer.__name__):
                self.assertEqual(renderer("2001:db8:dead:beef::/64"), "2001:db8:dead:beef::/64")
                self.assertEqual(renderer("2001:db8:cafe::10/128"), "host 2001:db8:cafe::10")
                self.assertEqual(renderer("any"), "any")

    def _sample_with(self, **rule_changes: object) -> dict:
        sample = copy.deepcopy(self.samples["EOS-01"])
        sample["input"]["cde_ingress"]["rules"][0].update(rule_changes)
        return sample

    def test_renderer_refuses_unrenderable_rules(self) -> None:
        cases = {
            "explicit deny rule": {"action": "deny"},
            "protocol ip": {"protocol": "ip"},
            "protocol icmp": {"protocol": "icmp"},
            "port any": {"destination_port": "any"},
            "port range": {"destination_port": "8000-8080"},
            "port zero": {"destination_port": "0"},
            "port too high": {"destination_port": "65536"},
            "port leading zero": {"destination_port": "0443"},
        }
        for name, change in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    render_candidate(
                        self._sample_with(**change),
                        self.render_contexts["EOS-01"],
                        self.environment,
                    )

    def test_renderer_refuses_non_deny_default(self) -> None:
        for default in ("permit", None):
            with self.subTest(default=default):
                sample = copy.deepcopy(self.samples["IOSXE-01"])
                sample["input"]["cde_ingress"]["default_action"] = default
                with self.assertRaises(ValueError):
                    render_candidate(
                        sample, self.render_contexts["IOSXE-01"], self.environment
                    )

    def test_renderer_accepts_udp_and_boundary_ports(self) -> None:
        for change in ({"protocol": "udp"}, {"destination_port": "1"},
                       {"destination_port": "65535"}):
            with self.subTest(change=change):
                check_renderable(self._sample_with(**change)["input"]["cde_ingress"])

    def test_only_expected_samples_are_unrenderable(self) -> None:
        corpus = json.loads((ROOT / "samples" / "normalized_devices.json").read_text())
        refused = set()
        for sample in corpus["samples"]:
            try:
                check_renderable(sample["input"]["cde_ingress"])
            except ValueError:
                refused.add(sample["sample_id"])
        self.assertEqual(refused, {"EOS-07", "EOS-10", "IOSXE-07", "IOSXE-10"})
        for sample in corpus["samples"]:
            if sample["sample_id"] in refused:
                self.assertFalse(sample["expected_allow"])

    def test_render_context_rejects_cli_injection(self) -> None:
        good = {"hostname": "dummy-eos-01", "acl_name": "DUMMY-CDE-IN", "interface": "Ethernet1"}
        check_render_context(good)
        for field, bad in (("hostname", "dummy\nusername x"), ("acl_name", "A B"),
                           ("interface", "Ethernet1\n shutdown"), ("hostname", "")):
            with self.subTest(field=field, value=bad):
                with self.assertRaises(ValueError):
                    check_render_context({**good, field: bad})
        with self.assertRaises(ValueError):
            render_candidate(self.samples["EOS-01"], {**good, "hostname": "x\ny"}, self.environment)

    def test_sample_data_uses_only_dummy_addresses(self) -> None:
        documentation = ipaddress.ip_network("2001:db8::/32")  # RFC 3849
        files = [ROOT / "samples" / "normalized_devices.json", *ROOT.glob("fixtures/*.json")]
        files += sorted((ROOT / "samples" / "cli").glob("*.cfg"))
        files += [ROOT / "policy_test.rego"]
        token = re.compile(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/[0-9]+)?|[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]+)?")
        for path in files:
            for candidate in token.findall(path.read_text()):
                try:
                    address = ipaddress.ip_network(candidate, strict=False)
                except ValueError:
                    continue
                if address.prefixlen == 0:
                    continue  # "any" written as a wildcard prefix
                with self.subTest(file=path.name, address=candidate):
                    self.assertEqual(address.version, 6, f"{candidate} is IPv4; samples use IPv6 only")
                    self.assertTrue(
                        address.subnet_of(documentation),
                        f"{candidate} is not in the IPv6 documentation range 2001:db8::/32",
                    )

    def test_sample_values_are_marked_as_dummy(self) -> None:
        corpus = json.loads((ROOT / "samples" / "normalized_devices.json").read_text())
        inputs = [sample["input"] for sample in corpus["samples"]]
        inputs += [json.loads(path.read_text()) for path in ROOT.glob("fixtures/*_input.json")]
        for data in inputs:
            device = data.get("device", {})
            with self.subTest(field="version", value=device.get("version")):
                self.assertIn("dummy", device.get("version", "dummy"))
            cde = data.get("cde_ingress", {})
            for flow in cde.get("approved_flows", []):
                if not isinstance(flow, dict):
                    continue
                for field, marker in (("id", "DUMMY-"), ("business_purpose", "Dummy purpose: ")):
                    if isinstance(flow.get(field), str):
                        with self.subTest(field=field, value=flow[field]):
                            self.assertTrue(flow[field].startswith(marker))
            for rule in cde.get("rules", []):
                for field, marker in (("name", "dummy-"), ("approval_id", "DUMMY-")):
                    if isinstance(rule, dict) and isinstance(rule.get(field), str):
                        with self.subTest(field=field, value=rule[field]):
                            self.assertTrue(rule[field].startswith(marker))
        for sample_id, context in self.render_contexts.items():
            with self.subTest(sample=sample_id):
                self.assertTrue(context["hostname"].startswith("dummy-"))
                self.assertTrue(context["acl_name"].startswith("DUMMY-"))
        self.assertTrue(corpus.get("_dummy_data", "").startswith("DUMMY DATA"))
        for path in ROOT.glob("fixtures/*_input.json"):
            with self.subTest(file=path.name):
                self.assertTrue(json.loads(path.read_text())["_dummy_data"].startswith("DUMMY DATA"))
        cli_label = (
            "! DUMMY DATA - IP addresses are from the IPv6 documentation range "
            "2001:db8::/32 (RFC 3849)"
        )
        for path in (ROOT / "samples" / "cli").glob("*.cfg"):
            with self.subTest(file=path.name, check="label"):
                self.assertEqual(path.read_text().splitlines()[0], cli_label)
            for line in path.read_text().splitlines():
                if line.startswith(("hostname ", "ip access-list ")):
                    with self.subTest(file=path.name, line=line):
                        self.assertIn("dummy", line.lower())


if __name__ == "__main__":
    unittest.main()
