import json
import subprocess
import sys
import unittest
from pathlib import Path

from esp_fusecheck.rules import (
    check_efuse_json,
    check_partitions,
    check_sdkconfig,
    parse_sdkconfig,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


class TestEspFusecheck(unittest.TestCase):
    def test_good_configs_pass(self) -> None:
        cfg = parse_sdkconfig(FIXTURES / "sdkconfig.good")
        self.assertEqual(check_sdkconfig(cfg), [])
        self.assertEqual(check_partitions(FIXTURES / "partitions.good.csv", cfg=cfg), [])
        self.assertEqual(check_efuse_json(FIXTURES / "efuse.good.json"), [])

    def test_reference_esp32c3_passes_strict(self) -> None:
        ref = ROOT / "reference-esp32c3"
        cfg = parse_sdkconfig(ref / "sdkconfig.defaults")
        self.assertEqual(check_sdkconfig(cfg), [])
        self.assertEqual(check_partitions(ref / "partitions.csv", cfg=cfg), [])

    def test_bad_sdkconfig_catches_footguns(self) -> None:
        cfg = parse_sdkconfig(FIXTURES / "sdkconfig.bad")
        ids = {f.rule_id for f in check_sdkconfig(cfg)}
        self.assertIn("FC004", ids)  # dev-mode flash encryption
        self.assertIn("FC006", ids)  # JTAG allowed
        self.assertIn("FC009", ids)  # UART flash decryption allowed
        self.assertIn("FC013", ids)  # partition table offset 0x8000 too small

    def test_bad_partitions_catches_alignment_overlap_and_nvs_keys(self) -> None:
        cfg = parse_sdkconfig(FIXTURES / "sdkconfig.bad")
        ids = {f.rule_id for f in check_partitions(FIXTURES / "partitions.bad.csv", cfg=cfg)}
        self.assertIn("FC101", ids)  # overlap
        self.assertIn("FC102", ids)  # unaligned app partition
        self.assertIn("FC104", ids)  # missing nvs_keys for NVS encryption

    def test_bad_efuse_catches_unlocked_fuses(self) -> None:
        ids = {f.rule_id for f in check_efuse_json(FIXTURES / "efuse.bad.json")}
        self.assertEqual(ids, {"FC201", "FC202", "FC203", "FC204", "FC205", "FC206"})

    def test_cli_json_output_and_exit_codes(self) -> None:
        good = subprocess.run(
            [
                sys.executable,
                "-m",
                "esp_fusecheck",
                "check",
                "--sdkconfig",
                str(FIXTURES / "sdkconfig.good"),
                "--partitions",
                str(FIXTURES / "partitions.good.csv"),
                "--efuse",
                str(FIXTURES / "efuse.good.json"),
                "--format",
                "json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        data = json.loads(good.stdout)
        self.assertEqual(data["errors"], 0)

        bad = subprocess.run(
            [
                sys.executable,
                "-m",
                "esp_fusecheck",
                "check",
                "--sdkconfig",
                str(FIXTURES / "sdkconfig.bad"),
                "--format",
                "json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad.returncode, 1)
        data_bad = json.loads(bad.stdout)
        self.assertGreaterEqual(data_bad["errors"], 4)


if __name__ == "__main__":
    unittest.main()
