import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

from esp_fusecheck.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
CUSTOM = 'CONFIG_PARTITION_TABLE_CUSTOM=y\nCONFIG_PARTITION_TABLE_CUSTOM_FILENAME="{}"\n'


class DiscoverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name) / "app"
        self.project.mkdir()

    def _sdkconfig(self, extra=""):
        good = (FIXTURES / "sdkconfig.good").read_text()
        (self.project / "sdkconfig").write_text(good + "\n" + extra)

    def _run(self, *extra):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(err):
            code = main(["check", "--project", str(self.project), *extra])
        return code, out.getvalue(), err.getvalue()

    def test_follows_custom_partition_table(self):
        self._sdkconfig(CUSTOM.format("parts.csv"))
        shutil.copy(FIXTURES / "partitions.bad.csv", self.project / "parts.csv")
        code, out, _ = self._run()
        self.assertEqual(code, 1)
        self.assertIn("FC1", out)

    def test_defaults_only_is_an_error_with_hint(self):
        (self.project / "sdkconfig.defaults").write_text("")
        code, _, err = self._run()
        self.assertEqual(code, 2)
        self.assertIn("--sdkconfig", err)

    def test_missing_partition_table_is_an_error(self):
        self._sdkconfig(CUSTOM.format("nope.csv"))
        self.assertEqual(self._run()[0], 2)

    def test_partition_table_outside_project_is_refused(self):
        (self.project.parent / "secret.txt").write_text("TOKEN=hunter2\n")
        self._sdkconfig(CUSTOM.format("../secret.txt"))
        code, out, err = self._run()
        self.assertEqual(code, 2)
        self.assertNotIn("hunter2", out + err)


if __name__ == "__main__":
    unittest.main()
