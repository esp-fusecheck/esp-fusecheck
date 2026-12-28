import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from esp_fusecheck.cli import main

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


if __name__ == "__main__":
    unittest.main()
