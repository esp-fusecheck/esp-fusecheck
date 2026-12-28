import json
import subprocess
import sys
import tempfile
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

    def test_fc104_depends_on_nvs_key_scheme(self) -> None:
        partitions = FIXTURES / "partitions.bad.csv"
        schemes = {
            "CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC": False,
            "CONFIG_NVS_SEC_KEY_PROTECT_USING_FLASH_ENC": True,
            None: True,
        }
        for scheme, expected in schemes.items():
            cfg = {"CONFIG_NVS_ENCRYPTION": "y"}
            if scheme:
                cfg[scheme] = "y"
            with self.subTest(scheme=scheme):
                ids = {f.rule_id for f in check_partitions(partitions, cfg=cfg)}
                self.assertEqual("FC104" in ids, expected)

    def test_fc104_accepts_numeric_nvs_keys_subtype(self) -> None:
        cfg = {"CONFIG_NVS_ENCRYPTION": "y"}
        for row in ("k, data, 0x04, , 0x1000,", "k, 0x01, 4, , 0x1000,"):
            with self.subTest(row=row), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "p.csv"
                path.write_text(row + "\n")
                self.assertNotIn("FC104", {f.rule_id for f in check_partitions(path, cfg=cfg)})

    def test_bad_efuse_catches_unlocked_fuses(self) -> None:
        ids = {f.rule_id for f in check_efuse_json(FIXTURES / "efuse.bad.json")}
        self.assertEqual(ids, {"FC201", "FC202", "FC203", "FC204", "FC205", "FC206", "FC207"})

    def test_real_espidf53_efuse_json_reads_raw_value(self) -> None:
        findings = check_efuse_json(FIXTURES / "efuse.espidf53.json")
        by_id = {f.rule_id: f for f in findings}
        # Must parse raw_value="0x0" (0), not human string value="Disable"
        self.assertIn("FC202", by_id)
        self.assertIn("is 0 ", by_id["FC202"].message)
        self.assertIn("FC203", by_id)
        self.assertIn("FC204", by_id)
        self.assertIn("FC207", by_id)
        self.assertNotIn("FC201", by_id)  # SECURE_BOOT_EN is true in dump

    def test_efuse_revocation_and_key_slot_exhaustion(self) -> None:
        import tempfile

        data = json.loads((FIXTURES / "efuse.good.json").read_text(encoding="utf-8"))
        data["SECURE_BOOT_KEY_REVOKE0"] = {"value": True, "raw_value": "0x1"}
        data["SECURE_BOOT_KEY_REVOKE1"] = {"value": True, "raw_value": "0x1"}
        data["SECURE_BOOT_KEY_REVOKE2"] = {"value": True, "raw_value": "0x1"}
        for i in range(6):
            data[f"KEY_PURPOSE_{i}"] = {"value": "HMAC_UP", "raw_value": "0x7"}

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "exhausted.json"
            p.write_text(json.dumps(data), encoding="utf-8")
            ids = {f.rule_id for f in check_efuse_json(p)}
            self.assertIn("FC208", ids)
            self.assertIn("FC209", ids)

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
