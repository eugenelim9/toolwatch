"""Registry metadata must stay consistent with the package."""
import json
import re
import unittest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "<!-- mcp-name: io.github.eugenelim9/toolwatch -->"


@unittest.skipIf(tomllib is None, 'tomllib needs Python 3.11+')
class ListingMetadata(unittest.TestCase):
    def setUp(self):
        self.server = json.loads((ROOT / "server.json").read_text("utf-8"))
        self.proj = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]

    def test_server_json_matches_pyproject(self):
        pkg = self.server["packages"][0]
        self.assertEqual(pkg["identifier"], self.proj["name"])
        self.assertEqual(pkg["version"], self.proj["version"])
        self.assertEqual(self.server["version"], self.proj["version"])
        self.assertEqual(pkg["transport"], {"type": "stdio"})
        self.assertEqual(self.server["name"], "io.github.eugenelim9/toolwatch")

    def test_description_within_registry_limit(self):
        self.assertLessEqual(len(self.server["description"]), 100)

    def test_package_name_script_launches_mcp_server(self):
        # uvx runs the script named like the package; it must be the MCP server.
        self.assertEqual(self.proj["scripts"][self.proj["name"]], "toolwatch.mcp_server:main")

    def test_readme_has_ownership_marker(self):
        self.assertIn(MARKER, (ROOT / "README.md").read_text("utf-8"))

    def test_glama_json(self):
        g = json.loads((ROOT / "glama.json").read_text("utf-8"))
        self.assertEqual(g["maintainers"], ["eugenelim9"])

    def test_no_income_or_sla_claims_in_listing(self):
        text = (ROOT / "LISTING.md").read_text("utf-8").lower()
        self.assertNotRegex(text, r"\b99\.\d+%|guarantee[sd]? uptime|earn")


if __name__ == "__main__":
    unittest.main()
