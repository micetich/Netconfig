from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from netconfig.config import ConfigError, load_config

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "netconfig.toml"


class ConfigLoadingTests(unittest.TestCase):
    def test_loads_example_config(self) -> None:
        config = load_config(EXAMPLE)
        self.assertEqual(config.checks, ("dns", "tcp", "http", "tls"))
        self.assertEqual(len(config.endpoints), 2)
        self.assertEqual(config.endpoints[0].name, "example")
        self.assertEqual(config.endpoints[0].host, "example.com")
        self.assertEqual(config.endpoints[0].ports, (80, 443))
        self.assertEqual(config.timeout_seconds, 5.0)
        self.assertEqual(config.targets[0].name, "example")

    def test_missing_file(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            load_config("/tmp/netconfig-does-not-exist.toml")
        self.assertIn("not found", str(ctx.exception))

    def test_rejects_cidr_target(self) -> None:
        text = """
checks = ["dns"]
[[targets]]
name = "lan"
host = "192.0.2.0/24"
"""
        with self.assertRaises(ConfigError) as ctx:
            self._load_text(text)
        self.assertIn("range or wildcard", str(ctx.exception))

    def test_rejects_cidr_endpoint(self) -> None:
        text = """
checks = ["dns"]
[[endpoints]]
name = "lan"
host = "192.0.2.0/24"
"""
        with self.assertRaises(ConfigError) as ctx:
            self._load_text(text)
        self.assertIn("range or wildcard", str(ctx.exception))

    def test_rejects_port_range_string(self) -> None:
        text = """
checks = ["tcp"]
[[targets]]
name = "web"
host = "example.com"
ports = ["1-1024"]
"""
        with self.assertRaises(ConfigError) as ctx:
            self._load_text(text)
        self.assertIn("explicit integers", str(ctx.exception))

    def test_rejects_unknown_check(self) -> None:
        text = """
checks = ["explode"]
[[targets]]
name = "web"
host = "example.com"
"""
        with self.assertRaises(ConfigError) as ctx:
            self._load_text(text)
        self.assertIn("unknown check", str(ctx.exception))

    def test_legacy_targets_still_load(self) -> None:
        text = """
checks = ["dns"]
[[targets]]
name = "web"
host = "example.com"
"""
        config = self._load_text(text)
        self.assertEqual(config.endpoints[0].name, "web")
        self.assertEqual(config.endpoints[0].checks, ())

    def test_per_endpoint_checks(self) -> None:
        text = """
[[endpoints]]
name = "dns-only"
host = "example.com"
checks = ["dns"]

[[endpoints]]
name = "web"
host = "example.com"
url = "https://example.com/"
ports = [443]
checks = ["tcp", "http", "tls"]
"""
        config = self._load_text(text)
        self.assertEqual(config.endpoints[0].checks, ("dns",))
        self.assertEqual(config.endpoints[1].checks, ("tcp", "http", "tls"))

    def test_rejects_wildcard_and_both_listings(self) -> None:
        with self.assertRaises(ConfigError):
            self._load_text(
                """
checks = ["dns"]
[[endpoints]]
name = "wild"
host = "*.example.com"
"""
            )
        with self.assertRaises(ConfigError) as ctx:
            self._load_text(
                """
checks = ["dns"]
[[endpoints]]
name = "one"
host = "example.com"
[[targets]]
name = "two"
host = "example.com"
"""
            )
        self.assertIn("either endpoints or targets", str(ctx.exception))

    def _load_text(self, text: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text, encoding="utf-8")
            return load_config(path)


if __name__ == "__main__":
    unittest.main()
