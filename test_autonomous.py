"""Behavioral checks for independent workers and commander handoffs."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import autonomous
from engine import DEFAULT_FLAG_PATTERN, Run, flag_from_target_observation


def config() -> dict:
    return {"title": "Two routes", "challenge": "Two routes /a and /b", "target_url": "http://example.local/",
            "files": [], "mode": "live", "execution_mode": "disabled", "docker_image": "python:3.13-slim",
            "branch_limit": 2, "max_rounds": 20, "max_minutes": 1,
            "flag_pattern": DEFAULT_FLAG_PATTERN, "orchestration_mode": "autonomous",
            "patrol_interval_seconds": 30}


class AutonomousTests(unittest.TestCase):
    def test_breakthrough_wakes_commander_without_interrupting_other_tool(self) -> None:
        observed = {}

        class FakeModel:
            def __init__(self, run):
                self.run = run

            def ask(self, system, payload, role):
                if role == "总指挥" and "认真解读原题" in system:
                    return {"summary": "两路并行验证", "clues": ["Two routes"], "hypotheses": [
                        {"title": "A", "source_quote": "Two routes", "hypothesis": "A route matters",
                         "expected": "A result", "first_action": {"tool": "http_request", "args": {"path": "/a"}}},
                        {"title": "B", "source_quote": "Two routes", "hypothesis": "B route matters",
                         "expected": "B result", "first_action": {"tool": "http_request", "args": {"path": "/b"}}}]}
                if role == "总指挥":
                    observed["reviewed"] = payload["pending_reports"]
                    observed["a_busy"] = payload["branches"][0]["current_work"] == "工具执行"
                    self.run.cancel.set()
                    return {"decision": "observe", "summary": "B 的线索需复核，A 继续", "accepted_facts": [],
                            "orders": [], "new_branches": []}
                if role == "B02":
                    evidence_id = self.run.branch("B02")["history"][-1]["evidence_id"]
                    return {"decision": "继续核验 B 的线索", "expected": "复现线索",
                            "action": {"tool": "http_request", "args": {"path": "/b2"}},
                            "milestone": {"kind": "breakthrough", "claim": "得到 B 特有线索",
                                          "evidence_id": evidence_id, "quote": "token leaked: 12345",
                                          "verified_how": "来自 B 路由回包", "limits": "尚未获得 flag",
                                          "next_blocker": "验证这个令牌的用途"}}
                return {"decision": "继续 A 实验", "expected": "A result",
                        "action": {"tool": "http_request", "args": {"path": "/a2"}}}

        class FakeTools:
            def execute(self, branch_id, action):
                path = action["args"]["path"]
                if path == "/a":
                    time.sleep(0.45)
                return json.dumps({"status": 200, "url": "http://example.local" + path,
                                   "body": "token leaked: 12345" if path == "/b" else "ordinary page"})

        with tempfile.TemporaryDirectory() as tmp:
            run = Run("autonomous-test", Path(tmp), config(), {"model": "fake"})
            with patch("engine.ModelClient", FakeModel):
                autonomous.run_autonomous(run, FakeTools())
            self.assertTrue(observed.get("reviewed"), run.state.get("error"))
            self.assertTrue(observed.get("a_busy"))
            self.assertEqual(run.state["milestone_reports"][0]["grounded"], True)
            self.assertEqual(run.branch("B01")["status"], "active")
            self.assertEqual(run.branch("B01")["steps"], 1)
            self.assertIn("M0001", run.state["reviewed_report_ids"])

    def test_unquoted_breakthrough_does_not_become_accepted_fact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = Run("unquoted-test", Path(tmp), config(), {"model": "fake"})
            branch = run.add_branch("B", "check B", "result")
            run._autonomous_wake = threading.Event()
            evidence = run.record_evidence(branch["id"], {"tool": "http_request", "args": {"path": "/b"}},
                                           json.dumps({"status": 200, "body": "ordinary page"}))
            autonomous.report_milestone(run, branch["id"], {"kind": "breakthrough", "claim": "获得管理员权限",
                                                                  "evidence_id": evidence["id"],
                                                                  "quote": "admin access granted"})
            self.assertFalse(run.state["milestone_reports"][0]["grounded"])
            self.assertEqual(run.branch(branch["id"])["progress"], "未验证")
            self.assertIsNone(run.state["evidence"][0]["progress"])

    def test_pause_waits_for_current_tool_result(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        class SlowTool:
            def execute(self, _branch_id, _action):
                entered.set()
                release.wait(2)
                return json.dumps({"status": 200, "body": "tool result retained"})

        with tempfile.TemporaryDirectory() as tmp:
            run = Run("safe-pause-test", Path(tmp), config(), {"model": "fake"})
            branch = run.add_branch("A", "inspect", "response")
            action = {"tool": "http_request", "args": {"path": "/a"}}
            worker = threading.Thread(target=run._execute_action,
                                      args=(SlowTool(), branch["id"], None, "test", "response", action))
            worker.start()
            self.assertTrue(entered.wait(1))
            run.update_branch(branch["id"], status="paused")
            release.set()
            worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertEqual(run.branch(branch["id"])["status"], "paused")
            self.assertEqual(run.branch(branch["id"])["steps"], 1)
            evidence_id = run.branch(branch["id"])["history"][0]["evidence_id"]
            self.assertIn("tool result retained", (run.root / f"observations/{int(evidence_id[1:]):04d}.txt").read_text())

    def test_new_branch_receives_only_commander_accepted_facts(self) -> None:
        class Manager:
            def ask(self, _system, payload, _role):
                return {"decision": "direct", "summary": "从已验证线索开新分支",
                        "accepted_facts": [{"branch_id": "B01", "evidence_id": "E0001",
                                            "quote": "known endpoint /api/two", "meaning": "接口存在",
                                            "limits": "尚未证明可利用"}], "orders": [],
                        "new_branches": [{"parent_id": "B01", "title": "验证接口",
                                          "source_quote": "Two routes", "hypothesis": "接口可能有状态差异",
                                          "expected": "响应改变", "fact_ids": ["E0001"],
                                          "first_action": {"tool": "http_request", "args": {"path": "/api/two"}}}]}

        with tempfile.TemporaryDirectory() as tmp:
            cfg = config()
            cfg["branch_limit"] = 3
            run = Run("handoff-test", Path(tmp), cfg, {"model": "fake"})
            parent = run.add_branch("原方向", "未经证实的猜想", "观察")
            evidence = run.record_evidence(parent["id"], {"tool": "http_request", "args": {"path": "/"}},
                                           json.dumps({"status": 200, "body": "known endpoint /api/two"}))
            self.assertEqual(evidence["id"], "E0001")
            run._autonomous_seen_reports = set()
            run._autonomous_wake = threading.Event()
            run._autonomous_deadline = time.monotonic() + 60
            autonomous._commander_review(run, Manager(), "test")
            child = run.branch("B02")
            self.assertEqual([fact["evidence_id"] for fact in child["handoff_facts"]], ["E0001"])
            self.assertNotIn("未经证实的猜想", json.dumps(child["handoff_facts"], ensure_ascii=False))
            self.assertEqual(child["history"], [])

    def test_faster_branch_cannot_pause_slow_branch_without_own_evidence(self) -> None:
        class Manager:
            def ask(self, _system, _payload, _role):
                return {"decision": "direct", "summary": "B01 更快，但 B02 尚未排除",
                        "accepted_facts": [], "parallelism": 2,
                        "orders": [{"branch_id": "B02", "operation": "pause",
                                    "reason": "B01 走得比较快，B02 暂时还没有结果，所以想停掉 B02"}],
                        "new_branches": []}

        with tempfile.TemporaryDirectory() as tmp:
            run = Run("no-premature-prune", Path(tmp), config(), {"model": "fake"})
            run.add_branch("fast", "first", "result")
            slow = run.add_branch("slow", "second", "result")
            run.update_branch(slow["id"], steps=2)
            run._autonomous_seen_reports = set()
            run._autonomous_wake = threading.Event()
            run._autonomous_deadline = time.monotonic() + 60
            autonomous._commander_review(run, Manager(), "test")
            self.assertEqual(run.branch(slow["id"])["status"], "active")
            self.assertTrue(any(e["kind"] == "commander_order_rejected" for e in run.events))
            self.assertTrue(autonomous._board(run)["recent_rejections"])

    def test_repeated_pause_of_already_paused_branch_is_ignored(self) -> None:
        class Manager:
            def ask(self, _system, _payload, _role):
                return {"decision": "direct", "summary": "保持原有暂停",
                        "orders": [{"branch_id": "B01", "operation": "pause",
                                    "reason": "该分支已经暂停，本次没有新增证据"}],
                        "accepted_facts": [], "new_branches": []}

        with tempfile.TemporaryDirectory() as tmp:
            run = Run("no-repeat-pause", Path(tmp), config(), {"model": "fake"})
            branch = run.add_branch("A", "inspect", "response")
            run.update_branch(branch["id"], status="paused")
            run._autonomous_seen_reports = set()
            run._autonomous_wake = threading.Event()
            run._autonomous_deadline = time.monotonic() + 60
            autonomous._commander_review(run, Manager(), "test")
            self.assertEqual(run.branch(branch["id"])["status"], "paused")
            self.assertFalse(any(e["kind"] in {"commander_order", "commander_order_rejected"}
                                 for e in run.events))

    def test_commander_fetches_raw_evidence_only_on_request(self) -> None:
        seen = []

        class Manager:
            def ask(self, _system, payload, _role):
                seen.append(payload)
                if len(seen) == 1:
                    return {"decision": "direct", "summary": "先查原始回包",
                            "inspect_evidence_ids": ["E0001"],
                            "orders": [{"branch_id": "B01", "operation": "pause",
                                        "reason": "尚待核对原始回包，暂时想停止这个分支"}]}
                return {"decision": "observe", "summary": "回包只是普通页面，继续观察",
                        "accepted_facts": [], "orders": [], "new_branches": []}

        with tempfile.TemporaryDirectory() as tmp:
            run = Run("on-demand-inspect", Path(tmp), config(), {"model": "fake"})
            branch = run.add_branch("A", "inspect", "response")
            run.record_evidence(branch["id"], {"tool": "http_request", "args": {"path": "/"}},
                                json.dumps({"status": 200, "body": "ordinary page only"}))
            run._autonomous_seen_reports = set()
            run._autonomous_wake = threading.Event()
            run._autonomous_deadline = time.monotonic() + 60
            autonomous._commander_review(run, Manager(), "test")
            self.assertEqual(len(seen), 2)
            self.assertNotIn("ordinary page only", json.dumps(seen[0]))
            self.assertIn("ordinary page only", json.dumps(seen[1]))
            self.assertEqual(run.branch(branch["id"])["status"], "active")
            self.assertTrue(any(e["kind"] == "commander_inspect" for e in run.events))

    def test_multiline_quote_matches_decoded_tool_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = Run("quoted-tool-output", Path(tmp), config(), {"model": "fake"})
            branch = run.add_branch("inspect", "read disassembly", "see branch")
            run._autonomous_wake = threading.Event()
            raw = "8bc: compare stack value\n8c9: call system@plt"
            evidence = run.record_evidence(branch["id"], {"tool": "elf_inspect", "args": {}},
                                           json.dumps({"stdout": raw, "exit_code": 0}))
            autonomous.report_milestone(run, branch["id"], {"kind": "breakthrough",
                                                                  "claim": "发现真实分支",
                                                                  "evidence_id": evidence["id"],
                                                                  "quote": raw})
            self.assertTrue(run.state["milestone_reports"][0]["grounded"])

    def test_online_run_requires_target_output_for_flag_candidate(self) -> None:
        class FakeTools:
            def execute(self, _branch_id, action):
                if action["tool"] == "read_file":
                    return json.dumps({"text": "flag{example_in_attachment}"})
                return json.dumps({"status": 200, "url": "http://example.local/",
                                   "body": "flag{example_from_target}"})

        with tempfile.TemporaryDirectory() as tmp:
            run = Run("target-proof-test", Path(tmp), config(), {"model": "fake"})
            branch = run.add_branch("A", "inspect", "target reply")
            tool = FakeTools()
            run._execute_action(tool, branch["id"], None, "read", "file", {"tool": "read_file", "args": {}})
            self.assertIsNone(run.state["candidate_flag"])
            run._execute_action(tool, branch["id"], None, "probe", "reply",
                                {"tool": "http_request", "args": {"path": "/"}})
            self.assertEqual(run.state["candidate_flag"]["value"], "flag{example_from_target}")

    def test_candidate_extractor_ignores_request_and_sent_bytes(self) -> None:
        web = json.dumps({"status": 200, "url": "http://example.local/flag{guessed_payload}",
                          "body": "ordinary response", "headers": {}})
        tcp = json.dumps({"operation": "send", "sent_text": "flag{guessed_payload}",
                          "text": "try again", "received_bytes": 9})
        self.assertIsNone(flag_from_target_observation("http_request", web, DEFAULT_FLAG_PATTERN))
        self.assertIsNone(flag_from_target_observation("tcp", tcp, DEFAULT_FLAG_PATTERN))
        web_reply = json.dumps({"status": 200, "url": "http://example.local/",
                                "body": "flag{real_target_reply}"})
        self.assertEqual(flag_from_target_observation("http_request", web_reply, DEFAULT_FLAG_PATTERN),
                         "flag{real_target_reply}")


if __name__ == "__main__":
    unittest.main()
