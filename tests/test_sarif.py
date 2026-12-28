import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from esp_fusecheck.cli import main
from esp_fusecheck.rules import Finding
from esp_fusecheck.sarif import to_sarif

FIXTURES = Path(__file__).parent / "fixtures"


def _finding(severity="ERROR", source="partitions.csv"):
    return Finding("FC999", severity, source, "msg", "fix")


def _location(source, root):
    log = to_sarif([_finding(source=source)], root=root)
    return log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]


class SarifTests(unittest.TestCase):
    def test_levels_and_deduplicated_rules(self):
        run = to_sarif([_finding("ERROR"), _finding("WARN"), _finding("INFO")])["runs"][0]
        self.assertEqual([r["level"] for r in run["results"]], ["error", "warning", "note"])
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)

    def test_line_suffix_and_relative_path(self):
        root = Path(tempfile.gettempdir()).resolve()
        loc = _location(f"{root / 'my dir' / 'partitions.csv'}:7", root)
        self.assertEqual(loc["artifactLocation"]["uri"], "my%20dir/partitions.csv")
        self.assertEqual(loc["region"]["startLine"], 7)

    def test_outside_root_uses_basename(self):
        root = Path(tempfile.gettempdir()).resolve() / "repo"
        loc = _location(str(root.parent / "efuse.json"), root)
        self.assertEqual(loc["artifactLocation"], {"uri": "efuse.json"})
        self.assertEqual(loc["region"]["startLine"], 1)

    def test_cli_writes_file_and_keeps_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.sarif"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(["check", "--sdkconfig", str(FIXTURES / "sdkconfig.bad"),
                             "--format", "sarif", "--output", str(out)])
            self.assertEqual(code, 1)
            self.assertTrue(json.loads(out.read_text())["runs"][0]["results"])
            self.assertIn("Summary:", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
