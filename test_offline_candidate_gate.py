"""A static offline answer-shaped string must not finish a run."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from engine import DEFAULT_FLAG_PATTERN, Run


def make_run(root: Path) -> Run:
    config = {"title": "offline fixture", "challenge": "inspect an attachment", "target_url": "",
              "files": [], "mode": "live", "execution_mode": "disabled",
              "docker_image": "python:3.13-slim", "branch_limit": 1, "max_rounds": 10,
              "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
    run = Run("testofflead1", root, config, {"model": "fixture"})
    run.add_branch("first", "inspect", "one result")
    return run


def add_python_evidence(run: Run, value: str, code: str, *, raw: bool = True) -> None:
    observations = run.root / "observations"
    observations.mkdir(exist_ok=True)
    raw_name = "observations/python_stdout.bin"
    if raw:
        (run.root / raw_name).write_bytes((value + "\n").encode())
    (run.root / "observations/0001.txt").write_text(json.dumps({
        "exit_code": 0, "stdout": value, "stdout_path": raw_name}), encoding="utf-8")
    run.state["evidence"].append({"id": "E0001", "branch": "B01", "tool": "run_python",
                                  "artifact": "observations/0001.txt"})
    run.branch("B01")["history"].append({"evidence_id": "E0001",
                                           "action": {"tool": "run_python", "args": {"code": code}}})


class OfflineCandidateGateTests(unittest.TestCase):
    def test_static_string_is_only_a_lead(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = make_run(Path(temp))
            run._handle_candidate("flag{visible_literal}", "B01", "E0001")
            self.assertIsNone(run.state["candidate_flag"])
            self.assertEqual(run.state["candidates"][0]["value"], "flag{visible_literal}")
            self.assertFalse(run.state["candidates"][0]["verified"])

    def test_python_literal_or_forged_stdout_cannot_stop(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = make_run(Path(temp))
            value = "flag{computed_output}"
            add_python_evidence(run, value, f"print('{value}')")
            report = {"candidate": value, "evidence_id": "E0001", "quote": value,
                      "method": "I computed and checked the value independently", "reproduced": True}
            self.assertFalse(run._verify_offline_candidate("B01", report))
            self.assertIsNone(run.state["candidate_flag"])
        with tempfile.TemporaryDirectory() as temp:
            run = make_run(Path(temp))
            add_python_evidence(run, value, "print('flag{' + 'computed_output' + '}')", raw=False)
            self.assertFalse(run._verify_offline_candidate("B01", report))
            self.assertIsNone(run.state["candidate_flag"])

    def test_reproduced_python_output_and_report_promote_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = make_run(Path(temp))
            value = "flag{computed_output}"
            run._handle_candidate(value, "B01", "E0000")
            add_python_evidence(run, value, "print('flag{' + 'computed_output' + '}')")
            report = {"candidate": value, "evidence_id": "E0001", "quote": value,
                      "method": "Independent Python computation reproduced the output", "reproduced": True}
            self.assertTrue(run._verify_offline_candidate("B01", report))
            self.assertEqual(run.state["candidate_flag"]["source"], "offline_reproduced")
            self.assertFalse(run.state["candidate_flag"]["verified"])


if __name__ == "__main__":
    unittest.main()
