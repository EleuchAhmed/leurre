"""Tests for the PostToolUse edit hooks: gofmt_on_edit.py and secret_scan_on_edit.py."""
import os
import shutil
import tempfile
import unittest

from hooktest import FAKE_AWS_KEY_ID, FakeRepo, decision, run_hook

HAVE_GOFMT = shutil.which("gofmt") or os.access(os.path.expanduser("~/.local/go/bin/gofmt"), os.X_OK)


def edit(path):
    return {"tool_name": "Write", "tool_input": {"file_path": path}}


class Gofmt(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="leurre-gofmt-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def test_non_go_file_untouched(self):
        path = self.write("a.txt", "x  =  1\n")
        self.assertIsNone(run_hook("gofmt_on_edit.py", edit(path))[0])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), "x  =  1\n")

    @unittest.skipUnless(HAVE_GOFMT, "gofmt not installed")
    def test_formats_go_file(self):
        path = self.write("a.go", "package a\nfunc  F( ) {  }\n")
        self.assertIsNone(run_hook("gofmt_on_edit.py", edit(path))[0])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), "package a\n\nfunc F() {}\n")

    @unittest.skipUnless(HAVE_GOFMT, "gofmt not installed")
    def test_syntax_error_blocks(self):
        path = self.write("b.go", "package b\nfunc {\n")
        result, _ = run_hook("gofmt_on_edit.py", edit(path))
        self.assertEqual(decision(result), "block")

    def test_bad_input_ignored(self):
        self.assertIsNone(run_hook("gofmt_on_edit.py", "not json")[0])


class SecretScan(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepo()

    def tearDown(self):
        self.repo.cleanup()

    def scan(self, path):
        return run_hook("secret_scan_on_edit.py", edit(path), project_dir=self.repo.dir)

    def test_clean_file(self):
        self.assertIsNone(self.scan(self.repo.write("a.go", "package a\n"))[0])

    def test_secret_blocks_without_echoing_value(self):
        path = self.repo.write("internal/x/cfg.toml", "x = 1\nkey = \"%s\"\n" % FAKE_AWS_KEY_ID)
        result, raw = self.scan(path)
        self.assertEqual(decision(result), "block")
        self.assertIn("internal/x/cfg.toml:2", raw)
        self.assertNotIn(FAKE_AWS_KEY_ID, raw)

    def test_marked_fixture_passes(self):
        path = self.repo.write("testdata/a.json", '"%s" leurre:fake-secret\n' % FAKE_AWS_KEY_ID)
        self.assertIsNone(self.scan(path)[0])

    def test_outside_project_ignored(self):
        other = tempfile.mkdtemp(prefix="leurre-outside-")
        try:
            path = os.path.join(other, "x.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(FAKE_AWS_KEY_ID + "\n")
            self.assertIsNone(self.scan(path)[0])
        finally:
            shutil.rmtree(other, ignore_errors=True)

    def test_missing_file_ignored(self):
        self.assertIsNone(self.scan(os.path.join(self.repo.dir, "nope.txt"))[0])


if __name__ == "__main__":
    unittest.main()
