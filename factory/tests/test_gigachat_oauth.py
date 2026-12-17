"""Tests of the GigaChat OAuth token request (issue 905, GZDEV-388). The Factory packet adds the rest."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from getzilla_factory import gigachat_oauth as oauth  # noqa: E402


class GigaChatOAuthTests(unittest.TestCase):
    def test_settings_are_frozen_and_hold_the_connection_fields(self):
        settings = oauth.GigaChatSettings(
            token_url="https://oauth.example.invalid", client_id="client-1", api_key="S0VZ", scope="GIGACHAT_API_PERS"
        )
        with self.assertRaises(Exception):
            settings.scope = "other"
        self.assertNotIn("S0VZ", repr(settings))
        self.assertEqual(
            oauth.GigaChatSettings.__dataclass_fields__.keys(),
            {"token_url", "client_id", "api_key", "scope", "ca_bundle"},
        )


if __name__ == "__main__":
    unittest.main()
