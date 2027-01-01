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
        self.assertEqual(len(config.targets), 2)
        self.assertEqual(config.targets[0].name, "example")
        self.assertEqual(config.targets[0].host, "example.com")
        self.assertEqual(config.targets[0].ports, (80, 443))
        self.assertEqual(config.timeout_seconds, 5.0)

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

    def _load_text(self, text: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.toml"
            path.write_text(text, encoding="utf-8")
            return load_config(path)


if __name__ == "__main__":
    unittest.main()
