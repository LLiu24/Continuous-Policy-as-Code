import unittest

from render_h1_samples import (
    ROOT,
    SAMPLE_IDS,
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

    def test_address_renderers_reject_noncanonical_cidrs(self) -> None:
        for renderer in (eos_address, iosxe_address):
            for address in ("0.0.0.0/00", "198.51.100.1/24"):
                with self.subTest(renderer=renderer.__name__, address=address):
                    with self.assertRaises(ValueError):
                        renderer(address)


if __name__ == "__main__":
    unittest.main()
