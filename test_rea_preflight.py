"""Supervisor-directed REA preflight stays visible and precedes counted rounds."""

from __future__ import annotations

import tempfile
import hashlib
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import DEFAULT_FLAG_PATTERN, Run, Toolbox


def config(root: Path) -> dict:
    (root / "attachments").mkdir()
    (root / "attachments" / "chall").write_bytes(b"\x7fELF" + b"\0" * 40)
    return {"title": "ELF 题", "challenge": "分析附件中的程序", "target_url": "", "files": ["attachments/chall"],
            "mode": "live", "execution_mode": "disabled", "docker_image": "python:3.13-slim",
            "branch_limit": 2, "max_rounds": 0, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN,
            "rea_enabled": True}


class ReaPreflightTests(unittest.TestCase):
    def test_supervisor_chooses_rea_and_plan_sees_report_before_round_one(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = Run("pre123456789", root, config(root), {"model": "mock"})
            contexts = []

            class Manager:
                def __init__(self, _run: Run) -> None:
                    pass

                def ask(self, system: str, context: dict, *_args: object) -> dict:
                    contexts.append((system, context))
                    if "正式探索轮次尚未开始" in system:
                        return {"use_rea": True, "path": "attachments/chall", "reason": "ELF 是主附件"}
                    return {"summary": "根据 REA 证据实验", "hypotheses": [
                        {"title": "验证输入", "source_quote": "分析附件中的程序",
                         "hypothesis": "输入有异常", "expected": "响应变化",
                         "first_action": {"tool": "rea_analyze", "args": {
                             "path": "attachments/chall", "mode": "overview"}}}]}

            def fake_analyze(_root: Path, _names: list[str], _args: dict) -> str:
                digest = hashlib.sha256((root / "attachments" / "chall").read_bytes()).hexdigest()
                report = root / "analysis" / f"rea_{digest[:16]}" / "report.txt"
                report.parent.mkdir(parents=True)
                report.write_text("REA report: main uses fgets", encoding="utf-8")
                return "REA report: main uses fgets"

            with patch("engine.ModelClient", Manager), patch("rea_bridge.ready", return_value=True), \
                    patch("rea_bridge.analyze", side_effect=fake_analyze) as called:
                run._live(Toolbox(run))
            self.assertEqual(called.call_count, 1)
            self.assertEqual(run.state["round"], 0)
            self.assertTrue(run.state["initial_plan_done"])
            self.assertEqual(run.state["preflight"]["status"], "completed")
            self.assertEqual(run.state["branches"][0]["kind"], "preflight")
            self.assertEqual(run.state["branches"][0]["status"], "paused")
            self.assertEqual(run.state["branches"][1]["parent"], "B01")
            self.assertIsNone(run.state["branches"][1]["first_action"])
            self.assertIn("main uses fgets", contexts[1][1]["rea_reports"][0]["preview"])
            self.assertEqual(run.state["evidence"][0]["branch"], "B01")

    def test_supervisor_can_decline_without_calling_rea(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = Run("pre123456780", root, config(root), {"model": "mock"})

            class Manager:
                def __init__(self, _run: Run) -> None:
                    pass

                def ask(self, system: str, _context: dict, *_args: object) -> dict:
                    if "正式探索轮次尚未开始" in system:
                        return {"use_rea": False, "reason": "题面要求在线协议"}
                    return {"summary": "先做其他实验", "hypotheses": [
                        {"title": "协议", "source_quote": "分析附件中的程序",
                         "hypothesis": "交互状态异常", "expected": "不同响应"}]}

            with patch("engine.ModelClient", Manager), patch("rea_bridge.ready", return_value=True), \
                    patch("rea_bridge.analyze") as called:
                run._live(Toolbox(run))
            called.assert_not_called()
            self.assertEqual(run.state["preflight"]["status"], "skipped")
            self.assertFalse(run.state["branches"][0].get("kind"))
            self.assertIsNone(run.state["branches"][0]["parent"])

    def test_interrupted_preflight_resumes_same_branch(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = Run("pre123456781", root, config(root), {"model": "mock"})
            action = {"tool": "rea_analyze", "args": {"path": "attachments/chall", "mode": "overview"}}
            with patch("rea_bridge.ready", return_value=True):
                branch = run.add_branch("赛前 REA 分析", "查看 ELF", "得到报告", first_action=action)
                run.update_branch(branch["id"], kind="preflight")
                run.update(preflight={"status": "running", "path": "attachments/chall",
                                      "reason": "需要先分析", "branch_id": branch["id"]})
                with patch("rea_bridge.analyze", return_value="REA report: main") as called:
                    run._preflight_rea(None, Toolbox(run))
            self.assertEqual(called.call_count, 1)
            self.assertEqual(len(run.state["branches"]), 1)
            self.assertEqual(run.state["branches"][0]["steps"], 1)
            self.assertEqual(run.state["branches"][0]["status"], "paused")
            self.assertEqual(run.state["preflight"]["status"], "completed")

    def test_pivot_does_not_revive_preflight_branch(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = Run("pre123456782", root, config(root), {"model": "mock"})
            first = run.add_branch("赛前 REA 分析", "查看 ELF", "得到报告")
            run.update_branch(first["id"], kind="preflight", status="paused", steps=1)
            live = run.add_branch("实验", "检验输入", "服务响应", parent=first["id"])
            run._apply_review({"decision": "pivot", "reason": "改换实验"}, [{"branch_id": live["id"]}])
            self.assertEqual(run.branch(first["id"])["status"], "paused")


if __name__ == "__main__":
    unittest.main()
