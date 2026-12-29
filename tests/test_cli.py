import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from mavenvet.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(os.path.dirname(HERE), "examples")


def call(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_list_rules(self):
        code, out, _ = call(["--list-rules"])
        self.assertEqual(code, 0)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 10)
        self.assertTrue(any(line.startswith("http-repository") for line in lines))

    def test_pom_example(self):
        code, out, _ = call([os.path.join(EXAMPLES, "pom.xml"), "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("http-repository", out)
        self.assertIn("snapshot-dependency", out)

    def test_settings_example(self):
        code, out, _ = call([os.path.join(EXAMPLES, "settings.xml")])
        self.assertEqual(code, 1)
        self.assertIn("plaintext-password", out)
        self.assertIn("http-repository", out)

    def test_clean_example(self):
        code, out, _ = call([os.path.join(EXAMPLES, "clean", "pom.xml")])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_json_output(self):
        code, out, _ = call([os.path.join(EXAMPLES, "pom.xml"), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["files_scanned"], 1)
        rules = {f["rule"] for f in data["findings"]}
        self.assertIn("checksum-policy-ignore", rules)
        self.assertIn("system-scope-dependency", rules)

    def test_directory_scan(self):
        code, out, _ = call([EXAMPLES, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("3 file(s)", out)

    def test_missing_file(self):
        code, _, err = call(["/nonexistent/pom.xml"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_invalid_xml(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "pom.xml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("<project><unclosed>")
            code, _, err = call([path])
            self.assertEqual(code, 2)
            self.assertIn("invalid XML", err)

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = call([tmp])
            self.assertEqual(code, 2)
            self.assertIn("no Maven files", err)


if __name__ == "__main__":
    unittest.main()
