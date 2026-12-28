import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path

from esp_fusecheck.cli import _format_markdown, main
from esp_fusecheck.rule_catalog import RULES
from esp_fusecheck.rules import Finding

FIXTURES = Path(__file__).parent / "fixtures"


def _run(*extra, sdkconfig="sdkconfig.good"):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(["check", "--sdkconfig", str(FIXTURES / sdkconfig), *extra])
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_bad_efuse_json_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("not json")
            code, _, err = _run("--efuse", str(bad))
        self.assertEqual(code, 2)
        self.assertIn("could not read efuse JSON", err)

    def test_ignore_suppresses_and_reports(self):
        code, out, err = _run("--ignore", "fc004, FC006", sdkconfig="sdkconfig.bad")
        self.assertEqual(code, 1)  # other errors remain
        self.assertNotIn("FC004", out)
        self.assertNotIn("FC006", out)
        self.assertIn("FC004, FC006", err)

    def test_summary_file_appends_and_keeps_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            summary.write_text("existing\n")
            code, out, _ = _run("--summary-file", str(summary), sdkconfig="sdkconfig.bad")
            text = summary.read_text(encoding="utf-8")
        self.assertEqual(code, 1)
        self.assertTrue(text.startswith("existing\n"))
        self.assertIn("| ERROR | FC004 |", text)
        self.assertIn("Summary:", out)

    def test_markdown_escapes_cells_and_lists_ignored(self):
        report = _format_markdown([Finding("FC1", "ERROR", "a|b", "<img>\nx", "fix")], ["FC2"])
        self.assertIn("a\\|b", report)
        self.assertIn("&lt;img&gt; x", report)
        self.assertIn("Ignored 1 finding(s): FC2", report)

    def test_catalog_matches_rules_py(self):
        source = (FIXTURES.parent.parent / "esp_fusecheck" / "rules.py").read_text()
        emitted = dict(re.findall(r'rule_id="(FC\d+)",\s*severity="(\w+)"', source))
        emitted.update({rule_id: "ERROR" for rule_id in re.findall(r'"(FC\d+)",\n\s*"CONFIG_', source)})
        self.assertEqual(emitted, {rule_id: severity for rule_id, severity, _ in RULES})

    def test_list_rules(self):
        for fmt in ("text", "markdown"):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["list-rules", "--format", fmt]), 0)
            self.assertIn("FC206", out.getvalue())


if __name__ == "__main__":
    unittest.main()
