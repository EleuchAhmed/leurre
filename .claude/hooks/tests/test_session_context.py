"""Tests for session_context.py (SessionStart)."""
import unittest

from hooktest import FakeRepo, run_hook

ROADMAP = """# Roadmap

## M0 — Bootstrap
- [x] repo

## M1 — Match (D5)
- [x] normalize
- [ ] fingerprints
- [ ] fuzz

## M2 — IPC (D3)
- [ ] socket

## Status legend
- [ ] not a milestone
"""


class SessionContext(unittest.TestCase):
    def setUp(self):
        self.repo = FakeRepo()

    def tearDown(self):
        self.repo.cleanup()

    def context(self):
        result, _ = run_hook("session_context.py", {"hook_event_name": "SessionStart"}, project_dir=self.repo.dir)
        self.assertIsNotNone(result)
        return result["hookSpecificOutput"]["additionalContext"]

    def test_next_milestone_and_git(self):
        self.repo.write("docs/ROADMAP_V0.md", ROADMAP)
        ctx = self.context()
        self.assertIn("M1 — Match (D5) (1/3 items done)", ctx)
        self.assertIn("1 uncommitted file(s)", ctx)

    def test_all_done(self):
        self.repo.write("docs/ROADMAP_V0.md", "## M0 — A\n- [x] a\n")
        self.assertIn("All milestones", self.context())

    def test_no_roadmap(self):
        self.assertNotIn("milestone", self.context().lower())

    def test_bad_input_is_harmless(self):
        run_hook("session_context.py", "not json", project_dir=self.repo.dir)


if __name__ == "__main__":
    unittest.main()
