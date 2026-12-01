"""Focused integration checks for branching, evidence gates and model API."""

from __future__ import annotations

import json
import base64
import http.client
import io
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import app
import ctfy_agent
from engine import (DEFAULT_FLAG_PATTERN, ModelClient, Run, RunStopped, Toolbox,
                    decisive_evidence, docker_network_attempt, evidence_preview, flag_from_observation, offline_streak, parse_model_json,
                    route_keywords)


class FakeModel(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def do_POST(self) -> None:
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        system = data["messages"][0]["content"]
        task = json.loads(data["messages"][1]["content"])
        if "认真解读" in system:
            answer = {
                "summary": "先比较题面暗示的两个方向",
                "clues": ["second"],
                "hypotheses": [
                    {"title": "常规扫描", "hypothesis": "一般漏洞", "expected": "出现异常响应"},
                    {"title": "二次状态", "hypothesis": "第二次会改变状态", "expected": "得到 second response observed"},
                ],
            }
        elif "探索 Agent" in system:
            branch = task["branch"]["id"]
            path = "attachments/clue.txt" if branch == "B02" else "attachments/flag.txt" if branch == "B03" else ""
            answer = {"decision": f"检验 {branch}", "expected": "读取对应线索", "action": {"tool": "read_file" if path else "none", "args": {"path": path}}}
        else:
            answer = {
                "decision": "focus", "focus_branch_id": "B02", "reason": "B02 的工具输出支持继续细分",
                "progress_evidence": {"B02": "second response observed"},
                "new_branches": [{"parent_id": "B02", "title": "验证二次响应", "hypothesis": "继续检查结果", "expected": "出现候选 flag"}],
            }
        raw = json.dumps({"choices": [{"message": {"content": json.dumps(answer, ensure_ascii=False)}}], "usage": {"total_tokens": 10}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def config(files: list[str] | None = None) -> dict:
    return {"title": "测试题", "challenge": "第二次响应", "target_url": "", "files": files or [],
            "mode": "live", "execution_mode": "disabled", "docker_image": "python:3.13-slim",
            "branch_limit": 2, "max_rounds": 3, "max_minutes": 2, "flag_pattern": DEFAULT_FLAG_PATTERN}


class EngineTests(unittest.TestCase):
    def test_requested_stop_during_model_wait_is_not_run_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345781", Path(temp), config(), {"model": "mock"})
            run.stop()
            with patch.object(run, "_live", side_effect=RunStopped("已停止")):
                run._run()
            self.assertEqual(run.state["status"], "stopped")
            self.assertIsNone(run.state["error"])

    def test_empty_raw_http_reply_is_not_progress(self) -> None:
        observation = json.dumps({"status": None, "url": "http://127.0.0.1/", "body": "",
                                  "raw_path": "observations/empty.bin", "sent_bytes": 120,
                                  "received_bytes": 0})
        preview, salient = evidence_preview(observation)
        self.assertFalse(salient)
        self.assertIn("没有返回数据", preview)
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1/"
            run = Run("test12345711", Path(temp), cfg, {"model": "mock"})
            run.update(round=3, last_progress_round=1)
            entry = run.record_evidence("B01", {"tool": "http_raw", "args": {
                "request": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}}, observation)
            self.assertFalse(entry["salient"])
            self.assertEqual(run.state["last_progress_round"], 1)

    def test_raw_http_errors_stay_visible_without_resetting_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1/"
            run = Run("test12345712", Path(temp), cfg, {"model": "mock"})
            run.add_branch("原始请求", "比较目标响应", "观察真实变化")
            run.update(round=3, last_progress_round=1)

            def reply(status: int, date: str, body: str) -> str:
                wire = f"HTTP/1.1 {status} Result\r\nDate: {date}\r\n\r\n{body}"
                return json.dumps({"status": status, "url": "http://127.0.0.1/",
                                   "body": wire, "raw_path": "observations/capture.bin",
                                   "sent_bytes": 30, "received_bytes": len(wire)})

            action = {"tool": "http_raw", "args": {"request": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}}
            first = run.record_evidence("B01", action, reply(404, "Monday", "missing " + "x" * 450))
            repeat = run.record_evidence("B01", action, reply(404, "Tuesday", "missing " + "x" * 450))
            changed = run.record_evidence("B01", action, reply(404, "Wednesday", "different " + "x" * 450))
            self.assertTrue(first["salient"])
            self.assertTrue(first["progress"])
            self.assertFalse(repeat["salient"])
            self.assertFalse(repeat["progress"])
            self.assertTrue(changed["salient"])
            self.assertFalse(changed["progress"])
            self.assertEqual(run.state["last_progress_round"], 3)

            run.add_branch("另一方向", "比较另一种请求", "异常响应")
            other_branch = run.record_evidence("B02", action, reply(404, "Sunday", "new route " + "x" * 450))
            self.assertTrue(other_branch["progress"])

            two_responses = run.record_evidence("B01", action, reply(
                404, "Monday", "HTTP/1.1 200 OK\r\n\r\nsecondary result"))
            self.assertTrue(two_responses["salient"])
            self.assertTrue(two_responses["progress"])

            good = run.record_evidence("B01", action, reply(200, "Thursday", "new page"))
            same_page = run.record_evidence("B01", action, reply(200, "Friday", "new page"))
            self.assertTrue(good["progress"])
            self.assertFalse(same_page["salient"])
            self.assertFalse(same_page["progress"])
            self.assertEqual(run.state["last_progress_round"], 3)

            answer = run.record_evidence("B01", action, reply(404, "Saturday", "flag{observed}"))
            self.assertTrue(answer["progress"])

    def test_repeated_raw_http_errors_stall_a_branch(self) -> None:
        class RawErrors:
            count = 0

            def execute(self, _branch_id: str, _action: dict) -> str:
                self.count += 1
                wire = f"HTTP/1.1 404 Not Found\r\nDate: day {self.count}\r\n\r\nmissing {self.count}"
                return json.dumps({"status": 404, "url": "http://127.0.0.1/",
                                   "body": wire, "raw_path": "observations/capture.bin",
                                   "sent_bytes": 30, "received_bytes": len(wire)})

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1/"
            run = Run("test12345713", Path(temp), cfg, {"model": "mock"})
            run.add_branch("原始请求", "比较目标响应", "观察真实变化")
            action = {"tool": "http_raw", "args": {"request": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"}}
            errors = RawErrors()
            for round_number in range(1, 5):
                run.update(round=round_number)
                run._execute_action(errors, "B01", None, "继续比较", "目标变化", action)
            self.assertEqual(run.branch("B01")["no_progress"], 3)
            self.assertEqual(run.branch("B01")["status"], "stalled")

    def test_http_raw_preserves_duplicate_headers_and_request_bytes(self) -> None:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            port = listener.getsockname()[1]
            wire = (f"POST /wire HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    "X-Trace: one\r\nX-Trace: two\r\nContent-Length: 4\r\n\r\nping").encode()
            captured: list[bytes] = []

            def serve() -> None:
                with listener.accept()[0] as conn:
                    conn.settimeout(5)
                    chunks = bytearray()
                    while len(chunks) < len(wire):
                        part = conn.recv(len(wire) - len(chunks))
                        if not part:
                            break
                        chunks.extend(part)
                    captured.append(bytes(chunks))
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{port}/"
                run = Run("test12345710", Path(temp), cfg, {"model": "mock"})
                toolbox = Toolbox(run)
                try:
                    action = {"tool": "http_raw", "args": {"request": wire.decode("ascii")}}
                    result = json.loads(toolbox.execute("B01", action))
                    self.assertEqual(result["status"], 200)
                    self.assertEqual(result["sent_bytes"], len(wire))
                    self.assertIn("OK", result["body"])
                    self.assertEqual((Path(temp) / result["raw_path"]).read_bytes(),
                                     b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    rejected = toolbox.execute("B01", {"tool": "http_raw", "args": {
                        "request": "GET http://outside.invalid/ HTTP/1.1\r\nHost: outside.invalid\r\n\r\n"}})
                    self.assertIn("工具错误", rejected)
                finally:
                    toolbox.close()
            thread.join(5)
            self.assertEqual(captured, [wire])

    def test_http_alias_is_normalized_without_model_retry(self) -> None:
        class NeverCall:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("known alias should not spend a model call")

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1:18085/"
            run = Run("test12345708", Path(temp), cfg, {"model": "mock"})
            run.add_branch("HTTP", "检查目标", "收到响应")
            original = {"decision": "读取主页", "expected": "HTTP 响应",
                        "action": {"tool": "http", "args": {"url": "http://127.0.0.1:18085/"}}}
            repaired = run._repair_action(NeverCall(), run.branch("B01"), original)
            self.assertEqual(repaired["action"]["tool"], "http_request")
            self.assertEqual(original["action"]["tool"], "http")
            self.assertEqual(repaired["action"]["args"], original["action"]["args"])

    def test_http_header_list_and_unknown_tool_are_rejected_before_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1:18085/"
            run = Run("test12345709", Path(temp), cfg, {"model": "mock"})
            run.add_branch("HTTP", "检查目标", "收到响应")
            branch = run.branch("B01")
            malformed = {"tool": "http_request", "args": {"path": "/", "headers": [["X", "a"], ["X", "b"]]}}
            self.assertIn("headers", run._action_issue(branch, "test", "response", malformed))
            self.assertIn("未知工具", run._action_issue(branch, "test", "response", {"tool": "httpx", "args": {}}))
            bad_wire = {"tool": "http_raw", "args": {
                "request": "GET http://outside.invalid/ HTTP/1.1\r\nHost: outside.invalid\r\n\r\n"}}
            self.assertIn("相对路径", run._action_issue(branch, "test", "response", bad_wire))

    def test_final_review_preserves_last_valid_feedback_when_budget_is_empty(self) -> None:
        class NeverCall:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("no model call remains")

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update(max_model_calls=1, feedback_enabled=True)
            run = Run("test12345706", Path(temp), cfg, {"model": "mock"})
            prior = {"stuck_at": "利用", "cause": "此前已定位到验证卡点",
                     "evidence_ids": ["E0001"], "next_tests": ["复核目标回包"], "avoid": []}
            run.update(model_calls=1, reviews=[prior], status="completed",
                       evidence=[{"id": "E0001", "preview": "target response"}], round=2)
            run._checkpoint_review(NeverCall(), "预算结束")
            self.assertEqual(run.state["reviews"], [prior])
            run._finalize_review()
            self.assertEqual(run.state["final_review"]["cause"], prior["cause"])

    def test_failed_checkpoint_keeps_last_valid_feedback(self) -> None:
        class FailedModel:
            def ask(self, *_args: object) -> dict:
                raise ValueError("malformed reply")

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["feedback_enabled"] = True
            run = Run("test12345707", Path(temp), cfg, {"model": "mock"})
            prior = {"stuck_at": "验证", "cause": "先前的有效诊断", "evidence_ids": [],
                     "next_tests": [], "avoid": []}
            run.update(reviews=[prior])
            run._checkpoint_review(FailedModel(), "复查")
            self.assertEqual(run.state["reviews"], [prior])

    def test_invalid_initial_plan_retries_then_uses_original_material_fallback(self) -> None:
        class Planner:
            def __init__(self, reply: dict) -> None:
                self.reply = reply
                self.calls = 0

            def ask(self, *_args: object) -> dict:
                self.calls += 1
                return self.reply

        with tempfile.TemporaryDirectory() as temp:
            cfg = config(["attachments/challenge.elf"])
            cfg["target_url"] = "tcp://127.0.0.1:12345"
            cfg["max_model_calls"] = 20
            run = Run("test12345704", Path(temp), cfg, {"model": "mock"})
            valid = {"summary": "重试成功", "hypotheses": [{"title": "观察服务",
                     "hypothesis": "记录服务回应", "expected": "得到响应"}]}
            planner = Planner(valid)
            self.assertEqual(run._recover_initial_plan(planner, {"hypotheses": []})["summary"], "重试成功")
            self.assertEqual(planner.calls, 1)
            planner = Planner({"hypotheses": []})
            fallback = run._recover_initial_plan(planner, {"summary": "", "hypotheses": []})
            self.assertEqual(planner.calls, 1)
            self.assertEqual([item["first_action"]["tool"] for item in fallback["hypotheses"]],
                             ["tcp", "list_files"])
            self.assertTrue(all(item["source_quote"] == run.state["title"]
                                for item in fallback["hypotheses"]))
            run.update(model_calls=20)
            planner = Planner(valid)
            self.assertEqual(len(run._recover_initial_plan(planner, {})["hypotheses"]), 2)
            self.assertEqual(planner.calls, 0)

    def test_invalid_initial_plan_still_reaches_target_in_full_run(self) -> None:
        class InvalidPlanner(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b"original target banner"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                system = request["messages"][0]["content"]
                if "认真解读" in system or "刚才的回复没有" in system:
                    reply = {"summary": "invalid", "hypotheses": []}
                elif "探索 Agent" in system:
                    reply = {"decision": "读取入口", "expected": "得到响应", "action": {
                        "tool": "http_request", "args": {"method": "GET", "path": "/"}}}
                else:
                    reply = {"decision": "parallel", "reason": "继续观察", "progress_evidence": {},
                             "new_branches": []}
                raw = json.dumps({"choices": [{"message": {"content": json.dumps(reply)}}],
                                  "usage": {"total_tokens": 10}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), InvalidPlanner)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update(target_url=f"http://127.0.0.1:{server.server_port}/",
                           max_rounds=1, max_model_calls=10, feedback_enabled=False)
                run = Run("test12345705", Path(temp), cfg, {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                                                           "api_key": "", "model": "mock"})
                run.start()
                run.thread.join(timeout=12)
                self.assertFalse(run.thread.is_alive())
                self.assertEqual(run.state["status"], "completed")
                self.assertGreaterEqual(len(run.state["evidence"]), 1)
                self.assertTrue(any(event.get("kind") == "manager" and "通用观察" in event.get("message", "")
                                    for event in run.events))
                self.assertLessEqual(run.state["model_calls"], 10)
        finally:
            server.shutdown()
            server.server_close()

    def test_invalid_elf_tool_mode_is_repaired_before_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["rea_enabled"] = True
            run = Run("test12345703", Path(temp), cfg, {"model": "mock"})
            branch = run.add_branch("分析附件", "查看结构", "获取信息")
            issue = run._action_issue(branch, "REA 符号", "得到符号", {
                "tool": "rea_analyze", "args": {"mode": "symbols"}})
            self.assertIn("elf_inspect", issue)
            self.assertFalse(run._action_issue(branch, "REA 概览", "得到概览", {
                "tool": "rea_analyze", "args": {"mode": "overview"}}))
            with patch("elf_inspect.available", return_value=True):
                self.assertIn("mode 只能", run._action_issue(branch, "ELF 错误模式", "得到信息", {
                    "tool": "elf_inspect", "args": {"mode": "overview"}}))
                self.assertFalse(run._action_issue(branch, "ELF 符号", "得到符号", {
                    "tool": "elf_inspect", "args": {"mode": "symbols"}}))

    def test_local_api_model_call_limit_is_optional_and_strict(self) -> None:
        request = {"mode": "live", "challenge": "Test", "api_base": "https://example.test/v1",
                   "model": "mock-model"}
        defaults = app._validate(request)[0]
        self.assertIsNone(defaults["max_model_calls"])
        self.assertEqual(defaults["model_max_tokens"], 4096)
        self.assertEqual(app._validate({**request, "model_max_tokens": 16000})[0]["model_max_tokens"], 16000)
        self.assertEqual((defaults["max_rounds"], defaults["max_minutes"]), (600, 30))
        self.assertEqual(app._validate({**request, "max_rounds": 9999})[0]["max_rounds"], 600)
        self.assertEqual(app._validate({**request, "max_model_calls": 20})[0]["max_model_calls"], 20)
        for invalid in (0, -1, 1001, 1.5, True, "20.5"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                app._validate({**request, "max_model_calls": invalid})
        for invalid in (0, 1000, 16385, True, "4096.5"):
            with self.subTest(output_tokens=invalid), self.assertRaises(ValueError):
                app._validate({**request, "model_max_tokens": invalid})

    def test_limited_model_budget_keeps_three_workers_when_calls_allow(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["branch_limit"] = 3
            cfg["max_model_calls"] = 8
            run = Run("test12345702", Path(temp), cfg, {"model": "mock"})
            branches = [run.add_branch(f"方向 {i}", "验证", "观察", first_action={
                "tool": "read_file", "args": {"path": "attachments/missing.txt"}}) for i in range(3)]
            run.update(model_calls=1)
            self.assertEqual(len(run._select_branches(branches, 1)), 3)
            for branch in branches:
                run.update_branch(branch["id"], steps=1)
            run.update(model_calls=4)
            self.assertEqual(len(run._select_branches(branches, 2)), 3)
            run.update(model_calls=6)
            self.assertEqual(len(run._select_branches(branches, 3)), 1)
            run.update(model_calls=8)
            self.assertEqual(run._select_branches(branches, 4), [])
            run.update(max_model_calls=None)
            self.assertEqual(len(run._select_branches(branches, 4)), 3)

    def test_limited_budget_runs_multiple_rounds_without_exceeding_gateway_calls(self) -> None:
        class Target(BaseHTTPRequestHandler):
            count = 0

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                type(self).count += 1
                body = json.dumps({"observation": f"{self.path} #{type(self).count}"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Gateway(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                system = request["messages"][0]["content"]
                payload = json.loads(request["messages"][1]["content"])
                if "认真解读" in system:
                    answer = {"summary": "三种方向", "clues": [], "hypotheses": [
                        {"title": f"方向 {i}", "hypothesis": "比较响应", "expected": "新响应",
                         "first_action": {"tool": "http_request", "args": {"path": f"/start/{i}"}}}
                        for i in range(3)]}
                elif "单一假设" in system:
                    answer = {"decision": "读取新响应", "expected": "不同内容",
                              "action": {"tool": "http_request", "args": {
                                  "path": f"/next/{payload['branch']['id']}/{payload['branch']['steps']}",
                                  "force_refresh": True}}}
                else:
                    answer = {"decision": "parallel", "reason": "继续比较", "progress_evidence": {},
                              "new_branches": []}
                raw = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}],
                                  "usage": {"total_tokens": 10}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (Target, Gateway)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"target_url": f"http://127.0.0.1:{servers[0].server_port}/",
                            "branch_limit": 3, "max_rounds": 10, "max_model_calls": 10,
                            "feedback_enabled": False, "research_enabled": False})
                secret = {"model": "mock", "api_base": f"http://127.0.0.1:{servers[1].server_port}/v1",
                          "api_key": "local-test-key"}
                run = Run("test12345703", Path(temp), cfg, secret)
                run.update(route_discovery_seeded=True)
                tools = Toolbox(run)
                run._live(tools)
                self.assertLessEqual(run.state["model_calls"], 10)
                self.assertGreaterEqual(run.state["round"], 4)
                self.assertGreaterEqual(len(run.state["evidence"]), 7)
                tools.close()
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_built_payload_gets_one_target_validation_step_before_stalling(self) -> None:
        class CapturingModel:
            system = ""

            def ask(self, system: str, *_args: object) -> dict:
                self.system = system
                return {"decision": "本轮放弃发送", "expected": "无", "action": {"tool": "none", "args": {}}}

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "tcp://127.0.0.1:9"
            run = Run("test12345701", Path(temp), cfg, {"model": "mock"})
            branch = run.add_branch("长度实验", "需要精确字节", "发送后看目标响应")
            run.update(round=1)
            run.update_branch(branch["id"], no_progress=2)
            tools = Toolbox(run)
            report = run._execute_action(tools, branch["id"], None, "构建文件", "确认长度",
                                         {"tool": "payload_build", "args": {"parts": [
                                             {"repeat": {"hex": "41", "count": 12}}]}})
            current = run.branch(branch["id"])
            self.assertEqual(current["status"], "active")
            self.assertEqual(current["no_progress"], 2)
            self.assertEqual(current["pending_payload"]["size"], 12)
            run._apply_review({"decision": "pivot", "reason": "改查其他方向"}, [report])
            self.assertEqual(run.branch(branch["id"])["status"], "active")
            model = CapturingModel()
            run._agent_step(model, tools, branch["id"])
            self.assertIn("data_file", model.system)
            self.assertNotIn("pending_payload", run.branch(branch["id"]))
            self.assertEqual(run.branch(branch["id"])["status"], "stalled")
            tools.close()

    def test_none_and_tool_errors_are_not_new_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345698", Path(temp), config(), {"model": "mock"})
            none = run.record_evidence("B01", {"tool": "none", "args": {}},
                                       "未调用工具；请用下一个行动验证假设")
            error = run.record_evidence("B01", {"tool": "read_file", "args": {"path": "missing"}},
                                        "工具错误: ValueError: 文件不存在")
            self.assertFalse(none["salient"])
            self.assertFalse(error["salient"])

    def test_repeated_offline_observations_do_not_reset_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345699", Path(temp), config(), {"model": "mock"})
            action = {"tool": "read_file", "args": {"path": "attachments/info.txt", "offset": 0}}
            output = json.dumps({"path": "attachments/info.txt", "offset": 0, "text": "same"})
            first = run.record_evidence("B01", action, output)
            repeat = run.record_evidence("B01", action, output)
            changed = run.record_evidence("B01", {"tool": "read_file", "args": {
                "path": "attachments/info.txt", "offset": 4}},
                json.dumps({"path": "attachments/info.txt", "offset": 4, "text": "new"}))
            self.assertTrue(first["salient"])
            self.assertFalse(repeat["salient"])
            self.assertTrue(changed["salient"])

    def test_python_duplicate_uses_full_capture_not_random_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345700", Path(temp), config(), {"model": "mock"})
            folder = run.root / "observations"
            folder.mkdir(exist_ok=True)
            (folder / "one.bin").write_bytes(b"same full output")
            (folder / "two.bin").write_bytes(b"same full output")
            action = {"tool": "run_python", "args": {"code": "print('same full output')"}}
            first = run.record_evidence("B01", action, json.dumps({
                "exit_code": 0, "stdout": "same", "stdout_path": "observations/one.bin"}))
            repeat = run.record_evidence("B01", action, json.dumps({
                "exit_code": 0, "stdout": "same", "stdout_path": "observations/two.bin"}))
            self.assertTrue(first["salient"])
            self.assertFalse(repeat["salient"])

    def test_state_save_retries_brief_windows_reader_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345696", Path(temp), config(), {"model": "mock"})
            original_replace = __import__("os").replace
            calls = 0

            def replace_after_reader_closes(source: Path, target: Path) -> None:
                nonlocal calls
                calls += 1
                if calls <= 2:
                    raise PermissionError(5, "file is temporarily open")
                original_replace(source, target)

            with patch("engine.os.replace", side_effect=replace_after_reader_closes), patch("engine.time.sleep"):
                run.update(manager_note="retry worked")
            self.assertEqual(calls, 3)
            self.assertEqual(json.loads((Path(temp) / "state.json").read_text(encoding="utf-8"))
                             ["manager_note"], "retry worked")

    def test_offline_streak_resets_after_target_experiment(self) -> None:
        branch = {"history": [{"action": {"tool": "read_file"}},
                              {"action": {"tool": "run_python"}},
                              {"action": {"tool": "tcp"}},
                              {"action": {"tool": "rea_analyze"}},
                              {"action": {"tool": "none"}}]}
        self.assertEqual(offline_streak(branch), 2)
        branch["history"].append({"action": {"tool": "tcp"}})
        self.assertEqual(offline_streak(branch), 0)

    def test_offline_branch_prompt_requests_target_validation(self) -> None:
        class DecisionModel:
            system = ""

            def ask(self, system: str, *_args: object) -> dict:
                self.system = system
                return {"decision": "测试在线目标", "expected": "观察真实响应",
                        "action": {"tool": "tcp", "args": {"operation": "send", "data": "A"}}}

        class DummyTool:
            def execute(self, *_args: object) -> str:
                return json.dumps({"operation": "send", "sent_bytes": 1,
                                   "received_bytes": 2, "text": "ok"})

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "tcp://127.0.0.1:31337"
            run = Run("test12345697", Path(temp), cfg, {"model": "mock"})
            branch = run.add_branch("验证", "检查服务", "观察响应")
            branch["steps"] = 5
            branch["history"] = [{"action": {"tool": "run_python"}} for _ in range(5)]
            model = DecisionModel()
            report = run._agent_step(model, DummyTool(), branch["id"])
            self.assertIn("连续 5 步", model.system)
            self.assertEqual(report["action"]["tool"], "tcp")
            self.assertEqual(offline_streak(branch), 0)

    def test_docker_python_rejects_online_calls_before_execution(self) -> None:
        self.assertTrue(docker_network_attempt("import socket\nsocket.create_connection(('127.0.0.1', 31337))"))
        self.assertTrue(docker_network_attempt("import socket\ns = socket.socket()\ns.connect(('127.0.0.1', 31337))"))
        self.assertFalse(docker_network_attempt("print('socket.create_connection is unavailable')"))
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["execution_mode"] = "docker"
            cfg["target_url"] = "tcp://127.0.0.1:31337"
            run = Run("test12345693", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            observation = Toolbox(run).execute("B01", {"tool": "run_python", "args": {
                "code": "import socket\nsocket.create_connection(('127.0.0.1', 31337))"}})
            self.assertIn("Docker Python", observation)
            self.assertIn("tcp", observation)

    def test_timed_out_docker_python_removes_its_named_container(self) -> None:
        commands = []

        def fake_run(command, **_kwargs):
            commands.append(command)
            if command[:2] == ["docker", "run"]:
                raise subprocess.TimeoutExpired(command, 20)
            return SimpleNamespace(returncode=0, stderr=b"")

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["execution_mode"] = "docker"
            run = Run("test12345692", Path(temp), cfg, {"model": "mock"})
            with patch("engine.subprocess.run", side_effect=fake_run):
                observation = Toolbox(run)._python({"code": "while True: pass"})
        self.assertIn("隔离容器已停止", observation)
        name = commands[0][commands[0].index("--name") + 1]
        self.assertEqual(commands[1], ["docker", "rm", "-f", name])

    def test_math_package_hint_is_omitted_for_elf_tasks(self) -> None:
        class DecisionModel:
            system = ""

            def ask(self, system: str, *_args: object) -> dict:
                self.system = system
                return {"decision": "读取服务提示", "expected": "服务响应",
                        "action": {"tool": "tcp", "args": {"operation": "connect"}}}

        class RecordingTool:
            def execute(self, *_args: object) -> str:
                return json.dumps({"operation": "connect", "sent_bytes": 0,
                                   "received_bytes": 1, "text": "x", "connection_state": "open"})

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update({"execution_mode": "docker", "target_url": "tcp://127.0.0.1:31337",
                        "docker_image": "ctf-agent-pwnlab:2026-11-08"})
            plain = Run("test12345691", Path(temp) / "plain", cfg, {"model": "mock"})
            plain.add_branch("计算", "离线分析", "服务响应")
            model = DecisionModel()
            plain._agent_step(model, RecordingTool(), "B01")
            self.assertIn("sympy", model.system)

            cfg["files"] = ["attachments/chall"]
            elf_root = Path(temp) / "elf"
            (elf_root / "attachments").mkdir(parents=True)
            (elf_root / "attachments" / "chall").write_bytes(b"\x7fELFtest")
            with patch("elf_inspect.available", return_value=False):
                binary = Run("test12345690", elf_root, cfg, {"model": "mock"})
                binary.add_branch("二进制", "检查附件", "服务响应")
                model = DecisionModel()
                binary._agent_step(model, RecordingTool(), "B01")
            self.assertNotIn("sympy", model.system)

    def test_action_guard_rejects_wrong_target_protocol(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1:18089/"
            run = Run("test12345694", Path(temp), cfg, {"model": "mock"})
            branch = run.add_branch("HTTP 测试", "检查网页", "有 HTTP 响应")
            issue = run._action_issue(branch, "连接网页", "得到页面", {"tool": "tcp", "args": {
                "operation": "connect"}})
            self.assertIn("不是 tcp://", issue)
            issue = run._action_issue(branch, "对话", "得到页面", {"tool": "tcp_dialogue", "args": {
                "steps": [{"operation": "connect"}]}})
            self.assertIn("不是 tcp://", issue)
            cfg["target_url"] = "tcp://127.0.0.1:18090"
            run = Run("test12345695", Path(temp) / "tcp", cfg, {"model": "mock"})
            branch = run.add_branch("TCP 测试", "检查服务", "有 TCP 响应")
            issue = run._action_issue(branch, "请求网页", "得到页面", {"tool": "http_request",
                                                                  "args": {"method": "GET", "path": "/"}})
            self.assertIn("不是 HTTP(S)", issue)
            issue = run._action_issue(branch, "生成载荷", "得到精确字节", {"tool": "payload_build",
                           "args": {"segments": [{"data": "4142", "encoding": "hex"}]}})
            self.assertEqual(issue, "")
            issue = run._action_issue(branch, "生成载荷", "得到精确字节", {"tool": "payload_build",
                           "args": {"output": "generated/payload.bin"}})
            self.assertIn("parts", issue)
            issue = run._action_issue(branch, "发送数据", "得到响应", {"tool": "tcp_dialogue",
                           "args": {"steps": [{"operation": "connect", "expect": "MENU"},
                                               {"operation": "send", "data": "0xGG", "encoding": "hex"},
                                               {"operation": "send", "data": "B"}]}})
            self.assertIn("hex 无法解析", issue)
            issue = run._action_issue(branch, "发送数据", "得到响应", {"tool": "tcp_dialogue",
                           "args": {"steps": [{"operation": "send", "data": "A"}]}})
            self.assertIn("至少两次", issue)
            issue = run._action_issue(branch, "发送数据", "得到响应", {"tool": "tcp_dialogue",
                           "args": {"fresh": "false", "steps": [
                               {"operation": "send", "data": "A"},
                               {"operation": "send", "data": "B"}]}})
            self.assertIn("布尔值", issue)
            issue = run._action_issue(branch, "发送数据", "得到响应", {"tool": "tcp_dialogue",
                           "args": {"steps": [{"operation": "send", "data": "A"},
                                               {"operation": "send", "data": "B"}]}})
            self.assertEqual(issue, "")

    def test_action_repair_adds_missing_tcp_payload(self) -> None:
        class CorrectingModel:
            calls = 0

            def ask(self, *_args: object) -> dict:
                self.calls += 1
                return {"decision": "发送测试数据", "expected": "得到响应",
                        "action": {"tool": "tcp", "args": {"operation": "send", "data": "hello\n"}}}

        class RecordingTool:
            action: dict | None = None

            def execute(self, _branch_id: str, action: dict) -> str:
                self.action = action
                return json.dumps({"operation": "send", "sent_bytes": 6, "received_bytes": 2, "text": "ok"})

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "tcp://127.0.0.1:31337"
            run = Run("test12345694", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("发送测试数据", "验证发送后的响应", "服务接收数据",
                           first_action={"tool": "tcp", "args": {"operation": "send"}})
            model = CorrectingModel()
            tool = RecordingTool()
            report = run._agent_step(model, tool, "B01")
            self.assertEqual(model.calls, 1)
            self.assertEqual(report["action"]["args"]["operation"], "send")
            self.assertEqual(tool.action["args"]["data"], "hello\n")
            self.assertTrue(any("工具动作与意图不一致" in event["message"] for event in run.events))

    def test_first_tcp_connect_can_read_prompt_before_later_send(self) -> None:
        class NeverCall:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("A valid first connect must not need model repair")

        class RecordingTool:
            action: dict | None = None

            def execute(self, _branch_id: str, action: dict) -> str:
                self.action = action
                return json.dumps({"operation": "connect", "sent_bytes": 0,
                                   "received_bytes": 4, "text": "base", "connection_state": "open"})

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "tcp://127.0.0.1:31337"
            run = Run("test12345693", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("读取提示后发送答案", "先获取本次连接的参数，再发送数据", "服务给出参数",
                           first_action={"tool": "tcp", "args": {"operation": "connect"}})
            tool = RecordingTool()
            report = run._agent_step(NeverCall(), tool, "B01")
            self.assertEqual(report["action"]["args"]["operation"], "connect")
            self.assertEqual(tool.action["args"]["operation"], "connect")
            self.assertEqual(run.branch("B01")["steps"], 1)
            self.assertIn("连续两次", run._action_issue(run.branch("B01"), "再次连接", "提示",
                            {"tool": "tcp", "args": {"operation": "connect"}}))

    def test_invalid_tcp_hex_is_repaired_before_tool_execution(self) -> None:
        class CorrectingModel:
            calls = 0

            def ask(self, *_args: object) -> dict:
                self.calls += 1
                return {"decision": "发送已编码的测试字节", "expected": "得到响应",
                        "action": {"tool": "tcp", "args": {"operation": "send", "encoding": "hex",
                                                         "data": "41420a"}}}

        class RecordingTool:
            actions: list[dict]

            def __init__(self) -> None:
                self.actions = []

            def execute(self, _branch_id: str, action: dict) -> str:
                self.actions.append(action)
                return json.dumps({"operation": "send", "sent_bytes": 3, "received_bytes": 2, "text": "ok"})

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "tcp://127.0.0.1:31337"
            run = Run("test12345698", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("测试字节发送", "向目标发送字节", "观察响应",
                           first_action={"tool": "tcp", "args": {"operation": "send",
                                                                  "encoding": "hex", "data": "\\x41\\x42"}})
            branch = run.branch("B01")
            for bad in ("0x4142", "\\x41\\x42", "414", "GG"):
                issue = run._action_issue(branch, "发送", "得到响应", {"tool": "tcp", "args": {
                    "operation": "send", "encoding": "hex", "data": bad}})
                self.assertIn("无法解析", issue)
            self.assertFalse(run._action_issue(branch, "发送", "得到响应", {"tool": "tcp", "args": {
                "operation": "send", "encoding": "hex", "data": "41 42 0a"}}))
            (run.root / "generated" / "payload.bin").write_bytes(b"A\x00B")
            self.assertFalse(run._action_issue(branch, "发送", "得到响应", {"tool": "tcp", "args": {
                "operation": "send", "data_file": "generated/payload.bin"}}))
            self.assertIn("data_file 无效", run._action_issue(branch, "发送", "得到响应", {
                "tool": "tcp", "args": {"operation": "send", "data_file": "generated/missing.bin"}}))
            self.assertIn("read/close", run._action_issue(branch, "发送", "得到响应", {
                "tool": "tcp", "args": {"operation": "read", "data_file": "generated/payload.bin"}}))
            model = CorrectingModel()
            tool = RecordingTool()
            run._agent_step(model, tool, "B01")
            self.assertEqual(model.calls, 1)
            self.assertEqual(len(tool.actions), 1)
            self.assertEqual(tool.actions[0]["args"]["data"], "41420a")
            self.assertTrue(any("tcp hex" in event["message"] for event in run.events))

    def test_advisor_is_consulted_after_stall_even_with_earlier_clue(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345695", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.state["research_enabled"] = True
            run.state["last_progress_round"] = 7
            run.add_branch("先前线索", "继续验证", "目标响应")
            run.branch("B01")["progress"] = "有证据：早期线索"
            self.assertFalse(run._should_consult_advisor(7, []))
            self.assertTrue(run._should_consult_advisor(8, []))
            run.state["advisor"]["status"] = "ready"
            self.assertFalse(run._should_consult_advisor(9, []))

    def test_tcp_bookkeeping_is_not_target_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345696", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("输入检验", "观察服务响应", "目标数据")
            run.add_branch("其他方向", "检验另一假设", "目标数据")
            observation = json.dumps({"operation": "send", "sent_bytes": 81,
                                      "received_bytes": 24, "text": "This is not the password", "hex": "54686973"})
            evidence = run.record_evidence("B01", {"tool": "tcp"}, observation)
            self.assertFalse(decisive_evidence(observation, DEFAULT_FLAG_PATTERN))
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "统计数字不是目标输出",
                               "progress_evidence": {"B01": {"evidence_id": evidence["id"], "quote": "sent_bytes"}}}, [])
            self.assertEqual(run.branch("B01")["progress"], "未验证")
            self.assertEqual(run.branch("B01")["status"], "active")
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "错误响应只是线索",
                               "progress_evidence": {"B01": {"evidence_id": evidence["id"],
                                                             "quote": "This is not the password"}}}, [])
            self.assertTrue(run.branch("B01")["progress"].startswith("有线索："))
            self.assertEqual(run.branch("B02")["status"], "active")

    def test_repeated_tcp_reply_is_kept_out_of_shared_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345697", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            first = run.record_evidence("B01", {"tool": "tcp"}, json.dumps({
                "operation": "send", "sent_bytes": 16, "received_bytes": 2, "text": "no", "hex": "6e6f"}))
            second = run.record_evidence("B02", {"tool": "tcp"}, json.dumps({
                "operation": "send", "sent_bytes": 32, "received_bytes": 2, "text": "no", "hex": "6e6f"}))
            empty = run.record_evidence("B02", {"tool": "tcp"}, json.dumps({
                "operation": "read", "sent_bytes": 0, "received_bytes": 0, "text": "", "hex": ""}))
            self.assertTrue(first["salient"])
            self.assertFalse(second["salient"])
            self.assertFalse(empty["salient"])

    def test_dynamic_connect_greetings_are_clues_not_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345720", Path(temp), config(), {"model": "mock"})
            run.add_branch("初始连接", "读取初始提示", "检查是否有题目线索")
            run.update(round=3, last_progress_round=1)
            replies = iter((
                json.dumps({"operation": "connect", "sent_bytes": 0, "received_bytes": 25,
                            "text": "nonce 12345\nchoice>"}),
                json.dumps({"operation": "connect", "sent_bytes": 0, "received_bytes": 25,
                            "text": "nonce 67890\nchoice>"}),
            ))
            tools = SimpleNamespace(execute=lambda _branch, _action: next(replies))
            action = {"tool": "tcp", "args": {"operation": "connect"}}
            run._execute_action(tools, "B01", None, "读取初始提示", "出现问候", action)
            first = run.state["evidence"][-1]
            run._execute_action(tools, "B01", None, "再读初始提示", "出现新内容", action)
            second = run.state["evidence"][-1]
            self.assertTrue(first["salient"])
            self.assertFalse(first["progress"])
            self.assertFalse(second["salient"])
            self.assertFalse(second["progress"])
            self.assertEqual(run.state["last_progress_round"], 1)
            self.assertEqual(run.branch("B01")["no_progress"], 2)
            self.assertEqual(len(run.branch("B01")["history"]), 2)
            self.assertIn("nonce 12345", run.branch("B01")["history"][0]["observation"])

    def test_dynamic_tcp_structure_deduplicates_across_tools_but_keeps_new_signal(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345721", Path(temp), config(), {"model": "mock"})
            run.update(round=4, last_progress_round=1)
            first = run.record_evidence("B01", {"tool": "tcp"}, json.dumps({
                "operation": "send", "sent_bytes": 8, "received_bytes": 20,
                "text": "Rejected 12345"}))
            dialogue = run.record_evidence("B02", {"tool": "tcp_dialogue"}, json.dumps({
                "received_bytes": 20, "responses": [{"operation": "send", "sent_bytes": 8,
                                                  "received_bytes": 20, "text": "Rejected 67890"}]}))
            scripted = run.record_evidence("B02", {"tool": "target_script"}, json.dumps({
                "exit_code": 0, "timed_out": False, "sent_bytes": 8, "received_bytes": 20,
                "responses": [{"received_bytes": 20, "text": "Rejected 90123"}],
                "flag_candidates": []}))
            self.assertTrue(first["progress"])
            self.assertFalse(dialogue["progress"])
            self.assertFalse(scripted["progress"])
            self.assertEqual(run.state["last_progress_round"], 4)

            run.update(round=5)
            changed = run.record_evidence("B01", {"tool": "tcp"}, json.dumps({
                "operation": "send", "sent_bytes": 8, "received_bytes": 20,
                "text": "Accepted 67890"}))
            self.assertTrue(changed["salient"])
            self.assertTrue(changed["progress"])
            self.assertEqual(run.state["last_progress_round"], 5)

    def test_failed_tools_stay_in_own_history_without_shared_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345722", Path(temp), config(), {"model": "mock"})
            run.add_branch("失败实验", "检查结果", "获得目标反馈")
            run.update(round=3, last_progress_round=1)
            python_failure = run.record_evidence("B01", {"tool": "run_python"}, json.dumps({
                "exit_code": 1, "stdout": "", "stderr": "synthetic failure"}))
            elf_timeout = run.record_evidence("B01", {"tool": "elf_inspect"}, json.dumps({
                "exit_code": 0, "timed_out": True, "stdout": "partial output"}))
            script_output = json.dumps({"exit_code": 1, "timed_out": False,
                                        "sent_bytes": 0, "received_bytes": 25,
                                        "responses": [{"text": "nonce 12345\nchoice>", "received_bytes": 25}],
                                        "flag_candidates": [], "script_log_excerpt": "synthetic failure"})
            tools = SimpleNamespace(execute=lambda _branch, _action: script_output)
            run._execute_action(tools, "B01", None, "检查脚本", "得到响应",
                                {"tool": "target_script", "args": {"code": "pass"}})
            script_failure = run.state["evidence"][-1]
            for entry in (python_failure, elf_timeout, script_failure):
                self.assertFalse(entry["salient"])
                self.assertFalse(entry["progress"])
            self.assertEqual(run.shared_evidence(), [])
            self.assertEqual(run.state["last_progress_round"], 1)
            self.assertEqual(run.branch("B01")["history"][-1]["evidence_id"], script_failure["id"])
            self.assertIn("synthetic failure", run.branch("B01")["history"][-1]["observation"])

    def test_connect_reply_with_target_flag_remains_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345723", Path(temp), config(), {"model": "mock"})
            run.update(round=2, last_progress_round=1)
            entry = run.record_evidence("B01", {"tool": "tcp"}, json.dumps({
                "operation": "connect", "sent_bytes": 0, "received_bytes": 25,
                "text": "flag{synthetic_connect}"}))
            self.assertTrue(entry["salient"])
            self.assertTrue(entry["progress"])
            self.assertEqual(run.state["last_progress_round"], 2)

    def test_model_retries_malformed_json_once(self) -> None:
        requests: list[dict] = []

        class FlakyModel(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                content = "{decision:'focus' reason:'missing comma'}" if len(requests) == 1 else '{"decision":"focus"}'
                raw = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FlakyModel)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testretryjson", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model", "planner_thinking": "disabled"})
                self.assertEqual(ModelClient(run).ask("system", {}, "总指挥"), {"decision": "focus"})
                self.assertEqual(run.state["model_calls"], 2)
                self.assertIn("标准 JSON", requests[1]["messages"][0]["content"])
        finally:
            server.shutdown()
            server.server_close()

    def test_transient_model_connection_failure_retries_same_request(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["max_model_calls"] = 3
            run = Run("testtransport", Path(temp), cfg,
                      {"api_base": "https://model.example/v1", "api_key": "secret-key",
                       "model": "mock-model"})
            reply = io.BytesIO(json.dumps({"choices": [{"message": {
                "content": '{"decision":"continue"}'}}]}).encode())
            with patch("engine.urllib.request.urlopen", side_effect=[
                    urllib.error.URLError("TLS EOF"), reply]) as open_model, patch.object(
                    run.cancel, "wait", return_value=False) as wait:
                result = ModelClient(run).ask("system", {"challenge": "test"}, "B01")
            self.assertEqual(result, {"decision": "continue"})
            self.assertEqual(open_model.call_count, 2)
            self.assertEqual(wait.call_args.args, (2,))
            self.assertEqual(run.state["model_calls"], 2)
            self.assertEqual(sum(e["kind"] == "model_transport_error" for e in run.events), 1)
            self.assertNotIn("secret-key", (Path(temp) / "events.jsonl").read_text(encoding="utf-8"))

    def test_incomplete_model_response_retries_same_request(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("testincomplete", Path(temp), config(),
                      {"api_base": "https://model.example/v1", "api_key": "",
                       "model": "mock-model"})
            reply = io.BytesIO(json.dumps({"choices": [{"message": {
                "content": '{"decision":"continue"}'}}]}).encode())
            with patch("engine.urllib.request.urlopen", side_effect=[
                    http.client.IncompleteRead(b"", 100), reply]) as open_model, patch.object(
                    run.cancel, "wait", return_value=False):
                result = ModelClient(run).ask("system", {}, "总指挥")
            self.assertEqual(result, {"decision": "continue"})
            self.assertEqual(open_model.call_count, 2)
            self.assertEqual(run.state["model_calls"], 2)

    def test_manager_recovers_when_format_retry_returns_empty_body(self) -> None:
        requests: list[dict] = []

        class FlakyManager(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                content = ("{decision:'focus' reason:'missing comma'}" if len(requests) == 1 else
                           "" if len(requests) == 2 else '{"decision":"parallel"}')
                raw = json.dumps({"choices": [{"finish_reason": "length" if not content else "stop",
                                               "message": {"content": content}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FlakyManager)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testmanagerempty", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model"})
                self.assertEqual(ModelClient(run).ask("system", {}, "总指挥"),
                                 {"decision": "parallel"})
                self.assertEqual(run.state["model_calls"], 3)
                self.assertEqual(requests[1]["thinking"], {"type": "disabled"})
                self.assertEqual(requests[2]["thinking"], {"type": "disabled"})
        finally:
            server.shutdown()
            server.server_close()

    def test_model_transport_retry_stops_at_call_budget(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["max_model_calls"] = 2
            run = Run("testtransportbudget", Path(temp), cfg,
                      {"api_base": "https://model.example/v1", "api_key": "",
                       "model": "mock-model"})
            with patch("engine.urllib.request.urlopen", side_effect=urllib.error.URLError("TLS EOF")) as open_model, patch.object(
                    run.cancel, "wait", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "调用预算已满"):
                    ModelClient(run).ask("system", {}, "B01")
            self.assertEqual(open_model.call_count, 2)
            self.assertEqual(run.state["model_calls"], 2)

    def test_model_http_bad_request_is_not_retried(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("testtransport400", Path(temp), config(),
                      {"api_base": "https://model.example/v1", "api_key": "",
                       "model": "mock-model"})
            error = urllib.error.HTTPError("https://model.example/v1", 400, "bad", {}, io.BytesIO(b"bad input"))
            with patch("engine.urllib.request.urlopen", side_effect=error) as open_model:
                with self.assertRaisesRegex(RuntimeError, "HTTP 400"):
                    ModelClient(run).ask("system", {}, "B01")
            self.assertEqual(open_model.call_count, 1)

    def test_empty_worker_reply_disables_thinking_for_later_workers(self) -> None:
        requests: list[dict] = []

        class EmptyFirstModel(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                first = len(requests) == 1
                raw = json.dumps({"choices": [{"finish_reason": "length" if first else "stop",
                                               "message": {"content": "" if first else '{"decision":"ok"}',
                                                           "reasoning_content": "private-thought" if first else ""}}],
                                  "usage": {"total_tokens": 100,
                                            "completion_tokens_details": {"reasoning_tokens": 90 if first else 0}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), EmptyFirstModel)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testemptyreply", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model", "reasoning_effort": "low"})
                client = ModelClient(run)
                self.assertEqual(client.ask("system", {}, "B01"), {"decision": "ok"})
                self.assertEqual(client.ask("system", {}, "B02"), {"decision": "ok"})
                self.assertEqual(run.state["model_calls"], 3)
                self.assertEqual(requests[0]["reasoning_effort"], "low")
                self.assertEqual(requests[0]["max_tokens"], 4096)
                self.assertNotIn("thinking", requests[0])
                self.assertEqual(requests[1]["thinking"], {"type": "disabled"})
                self.assertEqual(requests[2]["thinking"], {"type": "disabled"})
                self.assertEqual(sum(event["kind"] == "model_gateway" for event in run.events), 1)
                self.assertNotIn("private-thought", json.dumps(run.events) +
                                 (Path(temp) / "state.json").read_text(encoding="utf-8"))
            with tempfile.TemporaryDirectory() as second:
                cfg = config()
                cfg["model_max_tokens"] = 16000
                run = Run("testhigheroutput", Path(second), cfg,
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model"})
                self.assertEqual(ModelClient(run).ask("system", {}, "B01"), {"decision": "ok"})
                self.assertEqual(requests[-1]["max_tokens"], 16000)
        finally:
            server.shutdown()
            server.server_close()

    def test_unrequested_native_tool_call_is_disabled_on_retry(self) -> None:
        requests: list[dict] = []

        class NativeToolReply(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                first = len(requests) == 1
                raw = json.dumps({"choices": [{"finish_reason": "tool_calls" if first else "stop",
                                               "message": {"content": "" if first else '{"decision":"ok"}',
                                                           "tool_calls": [{"id": "ignored"}] if first else []}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), NativeToolReply)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testnativetool", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model"})
                client = ModelClient(run)
                self.assertEqual(client.ask("system", {}, "B01"), {"decision": "ok"})
                self.assertEqual(client.ask("system", {}, "B02"), {"decision": "ok"})
                self.assertNotIn("tool_choice", requests[0])
                self.assertEqual(requests[1]["tool_choice"], "none")
                self.assertEqual(requests[2]["tool_choice"], "none")
                self.assertEqual(run.state["model_calls"], 3)
        finally:
            server.shutdown()
            server.server_close()

    def test_empty_planner_thought_disables_thinking_for_later_plans(self) -> None:
        requests: list[dict] = []

        class PlannerReply(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                first = len(requests) == 1
                raw = json.dumps({"choices": [{"finish_reason": "length" if first else "stop",
                                               "message": {"content": "" if first else '{"decision":"ok"}'}}],
                                  "usage": {"completion_tokens_details": {
                                      "reasoning_tokens": 4096 if first else 0}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), PlannerReply)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testplannerempty", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model"})
                client = ModelClient(run)
                self.assertEqual(client.ask("system", {}, "总指挥"), {"decision": "ok"})
                self.assertEqual(client.ask("system", {}, "总指挥"), {"decision": "ok"})
                self.assertNotIn("thinking", requests[0])
                self.assertEqual(requests[1]["thinking"], {"type": "disabled"})
                self.assertEqual(requests[2]["thinking"], {"type": "disabled"})
        finally:
            server.shutdown()
            server.server_close()

    def test_parser_accepts_literal_manager_object_without_eval(self) -> None:
        model_reply = "{decision:'focus',focus_branch_id:'B02',reason:'继续验证',new_branches:[]}"
        self.assertEqual(parse_model_json(model_reply)["focus_branch_id"], "B02")
        with self.assertRaises(ValueError):
            parse_model_json("{decision:__import__('os').system('echo unsafe')}")

    def test_planner_can_disable_thinking_without_disabling_explorer(self) -> None:
        requests: list[dict] = []

        class RecordingModel(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                raw = json.dumps({"choices": [{"message": {"content": '{"decision":"ok"}'}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), RecordingModel)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testthinking", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "", "model": "mock-model", "reasoning_effort": "low",
                           "planner_thinking": "disabled"})
                client = ModelClient(run)
                client.ask("system", {}, "总指挥")
                client.ask("system", {}, "重新规划")
                client.ask("system", {}, "探索 Agent")
            self.assertEqual(requests[0]["thinking"], {"type": "disabled"})
            self.assertNotIn("reasoning_effort", requests[0])
            self.assertEqual(requests[1]["thinking"], {"type": "disabled"})
            self.assertEqual(requests[2]["reasoning_effort"], "low")
            self.assertNotIn("thinking", requests[2])
        finally:
            server.shutdown()
            server.server_close()

    def test_anthropic_model_gateway_uses_messages_protocol(self) -> None:
        seen: list[dict] = []

        class AnthropicModel(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                seen.append({"path": self.path, "key": self.headers.get("x-api-key"),
                             "version": self.headers.get("anthropic-version"),
                             "authorization": self.headers.get("Authorization"),
                             "body": json.loads(self.rfile.read(int(self.headers["Content-Length"])))})
                raw = json.dumps({"content": [{"type": "text", "text": '{"decision":"check"}'}],
                                  "usage": {"input_tokens": 12, "output_tokens": 4}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), AnthropicModel)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                run = Run("testanthropic", Path(temp), config(),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1",
                           "api_key": "mock-key", "model": "mock-model", "llm_flavor": "anthropic"})
                self.assertEqual(ModelClient(run).ask("system prompt", {"challenge": "test"}, "supervisor"),
                                 {"decision": "check"})
                self.assertEqual(run.state["tokens"], 16)
                self.assertEqual(seen[0]["path"], "/v1/messages")
                self.assertEqual(seen[0]["key"], "mock-key")
                self.assertEqual(seen[0]["version"], "2023-06-01")
                self.assertIsNone(seen[0]["authorization"])
                self.assertEqual(seen[0]["body"]["system"], "system prompt")
                self.assertEqual(seen[0]["body"]["messages"],
                                 [{"role": "user", "content": '{"challenge": "test"}'}])
        finally:
            server.shutdown()
            server.server_close()

    def test_default_flag_pattern_preserves_ctf_prefix(self) -> None:
        import re

        for value in ("csawctf{example_value}", "picoCTF{example_value}",
                      "tpctf{example_value}", "flag{example_value}"):
            with self.subTest(value=value):
                self.assertEqual(re.search(DEFAULT_FLAG_PATTERN, value).group(0), value)

    def test_flag_extraction_decodes_tcp_newline_before_matching(self) -> None:
        response = json.dumps({"text": "banner\r\nflag{verified_value}\r\n", "received_bytes": 34})
        self.assertEqual(flag_from_observation(response, DEFAULT_FLAG_PATTERN),
                         "flag{verified_value}")
        self.assertTrue(decisive_evidence(response, DEFAULT_FLAG_PATTERN))

    def test_checkpoint_review_links_real_evidence_and_redacts_secrets(self) -> None:
        class Reviewer:
            def ask(self, *_args: object) -> dict:
                return {"stuck_at": "请求构造", "cause": "token=abc123 仍未找到正确字段",
                        "evidence_ids": ["E0001", "E9999"],
                        "next_tests": ["对比 token=abc123 的 JSON 字段"], "avoid": ["重复 404 路径"]}

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["feedback_enabled"] = True
            run = Run("test12345699", Path(temp), cfg, {"model": "mock"})
            run.add_branch("凭据字段", "测试不同字段", "状态差异")
            run.update(round=3)
            run.record_evidence("B01", {"tool": "http_request", "args": {"path": "/api"}},
                                '{"status":401,"url":"http://target/api","body":"missing token"}')
            run._checkpoint_review(Reviewer(), "连续探索后检查未解决的卡点")
            review = run.state["reviews"][-1]
            self.assertEqual(review["evidence_ids"], ["E0001"])
            self.assertNotIn("abc123", json.dumps(review))
            self.assertEqual(review["stuck_at"], "请求构造")
            run.update(status="completed")
            run._finalize_review()
            self.assertEqual(run.state["final_review"]["stuck_at"], "请求构造")
            self.assertEqual(run.state["final_review"]["avoid"], ["重复 404 路径"])

    def test_final_review_uses_last_round_evidence_instead_of_stale_checkpoint(self) -> None:
        class Reviewer:
            def __init__(self, _run: Run) -> None:
                pass

            def ask(self, *_args: object) -> dict:
                return {"stuck_at": "利用", "cause": "已找到入口，但本轮利用请求没有成功",
                        "evidence_ids": ["E0001"], "next_tests": ["检查请求格式"], "avoid": []}

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["feedback_enabled"] = True
            run = Run("test12345698", Path(temp), cfg,
                      {"api_base": "http://unused.invalid/v1", "api_key": "", "model": "mock"})

            def fake_live(_tools: Toolbox) -> None:
                run.add_branch("入口", "找到接口", "有响应")
                run.update(round=5, last_review_round=3, reviews=[
                    {"round": 3, "cause": "尚未找到入口", "stuck_at": "入口",
                     "evidence_ids": [], "next_tests": [], "avoid": []}])
                run.record_evidence("B01", {"tool": "http_request", "args": {"path": "/api/chat"}},
                                    '{"status":400,"url":"http://target/api/chat","body":"bad request"}')

            with patch.object(run, "_live", fake_live), patch("engine.ModelClient", Reviewer):
                run._run()
            self.assertEqual(run.state["status"], "completed")
            self.assertEqual(run.state["final_review"]["stuck_at"], "利用")
            self.assertEqual(run.state["final_review"]["evidence_ids"], ["E0001"])

    def test_research_advisor_keeps_public_sources_out_of_target_evidence(self) -> None:
        class AdvisorModel:
            calls = 0

            def ask(self, *_args: object) -> dict:
                self.calls += 1
                if self.calls == 1:
                    return {"queries": ["CTF web internal header writeup https://challenge.invalid/ token=abc123"]}
                return {"summary": "相似题目可能涉及内部请求头", "suggestions": [
                    {"source_id": "R01", "similarity": "内部头", "difference": "路径未知", "next_test": "比较请求头"},
                    {"source_id": "R99", "similarity": "虚构来源", "next_test": "忽略"}]}

        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["research_enabled"] = True
            run = Run("test12345697", Path(temp), cfg, {"model": "mock"})
            run.add_branch("内部路由", "检查代理头", "响应不同")
            source = {"url": "https://example.org/writeup", "title": "Example CTF", "snippet": "内部请求头"}
            with patch("engine.search_writeups", return_value=[source]) as search:
                run._consult_advisor(AdvisorModel())
            self.assertEqual(search.call_count, 1)
            self.assertEqual(run.state["advisor"]["status"], "ready")
            self.assertNotIn("abc123", json.dumps(run.state["advisor"]))
            self.assertNotIn("challenge.invalid", json.dumps(run.state["advisor"]))
            self.assertEqual([item["source_id"] for item in run.state["advisor"]["suggestions"]], ["R01"])
            self.assertEqual(run.state["evidence"], [])
            self.assertEqual(run.branch("B01")["progress"], "未验证")

    def test_early_manager_focus_cancels_pending_branch_write(self) -> None:
        release_worker = threading.Event()
        posts: list[str] = []

        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                raw = b'{"service_token":"mock-token"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                posts.append(self.path)
                self.send_response(200)
                self.end_headers()

        class Model:
            def ask(self, _system: str, _payload: dict, role: str) -> dict:
                if role == "B02":
                    release_worker.wait(3)
                    return {"decision": "测试修改", "action": {"tool": "http_request",
                            "args": {"path": "/change", "method": "POST"}}}
                if role == "总指挥":
                    release_worker.set()
                    return {"decision": "focus", "focus_branch_id": "B01", "reason": "发现服务令牌",
                            "progress_evidence": {"B01": {"evidence_id": "E0001", "quote": '"service_token"'}},
                            "new_branches": []}
                raise AssertionError(role)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                cfg["max_rounds"] = 1
                run = Run("test12345698", Path(temp), cfg, {"model": "mock"})
                run.add_branch("Leak", "read config", "token", first_action={
                    "tool": "http_request", "args": {"path": "/config", "method": "GET"}})
                run.add_branch("Other", "try change", "status")
                toolbox = Toolbox(run)
                with patch("engine.ModelClient", return_value=Model()):
                    run._live(toolbox)
                self.assertEqual(posts, [], [(e["kind"], e["message"], e.get("detail")) for e in run.events])
                self.assertEqual([b["status"] for b in run.state["branches"][:2]], ["focused", "paused"])
                self.assertTrue(any("待执行动作已取消" in e["message"] for e in run.events))
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_ui_resolves_current_checker_question_from_ctfy_instance(self) -> None:
        class Platform(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.path != "/api/v1/instances/instance-test" or self.headers.get("Authorization") != "Bearer platform-token":
                    self.send_response(403)
                    self.end_headers()
                    return
                raw = json.dumps({"challenge_id": "taskflow", "competition_id": "contest",
                                  "questions": [{"id": "old", "mode": "flag", "answered_correctly": True},
                                                {"id": "outage", "mode": "checker", "unlocked": True,
                                                 "answered_correctly": False}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Platform)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            cfg, secret = app._validate({"mode": "live", "title": "TaskFlow",
                                         "challenge": "Stop the worker. No flag.",
                                         "api_base": "http://example.test/v1", "model": "mock-model",
                                         "platform": {"url": f"http://127.0.0.1:{server.server_port}",
                                                      "instance_id": "instance-test"},
                                         "ctfy_token": "platform-token"})
            self.assertEqual(cfg["platform"]["question_id"], "outage")
            self.assertEqual(cfg["platform"]["question_mode"], "checker")
            self.assertEqual(cfg["platform"]["competition_id"], "contest")
            self.assertEqual(cfg["platform"]["challenge_id"], "taskflow")
            self.assertEqual(secret["ctfy_token"], "platform-token")
        finally:
            server.shutdown()
            server.server_close()

    def test_hosted_dry_run_writes_v3_result_without_model(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "task.json").write_text(json.dumps({"schema_version": 3, "result": "result.json"}), encoding="utf-8")
            with patch.dict("os.environ", {"CTFY_WORK_DIR": temp, "CTFY_EVAL_DRY_RUN": "1"}, clear=True):
                self.assertEqual(ctfy_agent.main(), 0)
            result = json.loads((root / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(result["schema_version"], 3)
            self.assertEqual(result["answers"], {})
            self.assertEqual(result["stop_reason"], "dry_run")
            self.assertEqual(result["turns"], 0)
            self.assertEqual(result["tool_calls_made"], 0)

    def test_hosted_config_preserves_unlimited_turns_and_checker_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            task = {"schema_version": 3, "run_mode": "instance", "max_turns": None,
                    "challenge": {"id": "sample", "name": "Opsboard", "description": "Grant operator rights"},
                    "competition_id": "contest", "target_instance": "instance-test",
                    "target_endpoints": [{"type": "http", "url": "https://example.test/"}],
                    "questions": [{"id": "root", "mode": "checker", "prompt": "No flag string"}]}
            cfg = ctfy_agent._task_config(task, Path(temp), "https://ctfy.example", "platform-token")
            self.assertIsNone(cfg["max_model_calls"])
            self.assertEqual(cfg["orchestration_mode"], "autonomous")
            self.assertEqual(cfg["branch_limit"], 4)
            self.assertEqual(cfg["patrol_interval_seconds"], 30)
            self.assertEqual(cfg["platform"]["question_mode"], "checker")
            self.assertEqual(cfg["platform"]["competition_id"], "contest")
            task["target_endpoints"] = [{"type": "tcp", "url": "gamebox.example:31337"}]
            self.assertEqual(ctfy_agent._task_config(task, Path(temp), "", "")["target_url"],
                             "tcp://gamebox.example:31337")

    def test_cross_branch_http_reuse_preserves_intentional_retries(self) -> None:
        class StaticTarget(BaseHTTPRequestHandler):
            calls = 0

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                type(self).calls += 1
                body = f"response {type(self).calls}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), StaticTarget)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test12345672", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                run.update(round=1)
                toolbox = Toolbox(run)
                action = {"tool": "http_request", "args": {"path": "/"}}
                first = toolbox.execute("B01", action)
                self.assertEqual(first, toolbox.execute("B02", action))
                self.assertEqual(StaticTarget.calls, 1)
                self.assertIn("response 2", toolbox.execute("B01", action))
                self.assertIn("response 3", toolbox.execute("B02", {"tool": "http_request", "args": {"path": "/", "force_refresh": True}}))
                self.assertEqual(StaticTarget.calls, 3)
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_http_batch_surfaces_non_404_result_first(self) -> None:
        class PathTarget(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b"flag{batch_found}" if self.path == "/good" else b"missing"
                self.send_response(200 if self.path == "/good" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), PathTarget)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test12345676", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                toolbox = Toolbox(run)
                result = json.loads(toolbox.execute("B01", {"tool": "http_batch", "args": {"paths": ["/bad", "/good"]}}))
                self.assertEqual(result["results"][0]["path"], "/good")
                self.assertIn("flag{batch_found}", result["results"][0]["body"])
                self.assertEqual(result["results"][1], {"path": "/bad", "status": 404})
                before = len(run.state["requests"])
                repeat = json.loads(toolbox.execute("B01", {"tool": "http_batch", "args": {"paths": ["/bad", "/bad", "/good"]}}))
                self.assertEqual(repeat["skipped_prior_404"], 1)
                self.assertEqual(len(run.state["requests"]), before + 1)
                run.record_evidence("B01", {"tool": "http_batch"}, json.dumps(result))
                self.assertTrue(run.shared_evidence())
                self.assertEqual(run.seen_http_paths()[-1]["path"], "/good")
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_http_discover_finds_clue_guided_route(self) -> None:
        class DiscoveryTarget(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b"flag{discovered}" if self.path == "/ops/debug" else b"not found"
                self.send_response(200 if self.path == "/ops/debug" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), DiscoveryTarget)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test12345681", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                toolbox = Toolbox(run)
                result = json.loads(toolbox.execute("B01", {"tool": "http_discover",
                                                              "args": {"keywords": ["debug", "ops"] + ["extra"] * 10,
                                                                       "max_paths": 80}}))
                self.assertIn("flag{discovered}", result["interesting"][0]["body"])
                self.assertTrue(result["interesting"][0]["has_flag"])
                self.assertLessEqual(result["scanned"], 80)
                self.assertTrue(run.state["requests"])
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_http_discover_stops_after_goal_route(self) -> None:
        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b"method not allowed" if self.path == "/api/notes" else b"missing"
                self.send_response(405 if self.path == "/api/notes" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test123456a7", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                toolbox = Toolbox(run)
                result = json.loads(toolbox.execute("B01", {"tool": "http_discover",
                    "args": {"keywords": ["notes", "memo", "save"], "max_paths": 120}}))
                self.assertTrue(any(row["path"] == "/api/notes" and row["status"] == 405
                                    for row in result["interesting"]))
                self.assertLess(result["scanned"], 80)
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_taskflow_hint_seeds_targeted_route_and_quote(self) -> None:
        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b"method not allowed" if self.path == "/api/worker/stop" else b"missing"
                self.send_response(405 if self.path == "/api/worker/stop" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"title": "TaskFlow — Knock Out the Job Worker",
                            "challenge": "The web tier stays up, but its background job worker can be paused through an operations endpoint.",
                            "target_url": f"http://127.0.0.1:{server.server_port}/"})
                run = Run("test123456b2", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                run.add_branch("initial", "inspect", "route")
                run._seed_route_discovery()
                branch = run.branch("B02")
                self.assertIn("worker", branch["first_action"]["args"]["keywords"])
                self.assertIn("background job worker", branch["source_quote"])
                toolbox = Toolbox(run)
                result = json.loads(toolbox.execute("B02", branch["first_action"]))
                self.assertTrue(any(row["path"] == "/api/worker/stop" and row["status"] == 405
                                    for row in result["interesting"]))
                self.assertLess(result["scanned"], 100)
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_http_discover_tests_two_segment_api_routes(self) -> None:
        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b'flag{nested_debug}' if self.path == "/api/debug/config" else b'missing'
                self.send_response(200 if self.path == "/api/debug/config" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test12345691", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                toolbox = Toolbox(run)
                result = json.loads(toolbox.execute("B01", {"tool": "http_discover",
                                                              "args": {"keywords": ["debug", "config"], "max_paths": 100}}))
                self.assertEqual(result["interesting"][0]["path"], "/api/debug/config")
                self.assertTrue(result["interesting"][0]["has_flag"])
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_supervisor_seeds_operator_route_discovery_after_first_round(self) -> None:
        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = b'{"error":"method not allowed"}' if self.path == "/api/operators/promote" else b'missing'
                self.send_response(405 if self.path == "/api/operators/promote" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class UnexpectedModel:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("seeded branch should execute without a worker model call")

        self.assertEqual(route_keywords("grant a non-admin staff operator rights")[:2],
                         ["operators", "promote"])
        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"title": "Opsboard", "challenge": "grant a non-admin staff operator rights",
                            "target_url": f"http://127.0.0.1:{server.server_port}/",
                            "flag_pattern": "(?!)"})
                run = Run("test12345694", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                run.add_branch("ordinary API", "inspect API", "find route")
                run._seed_route_discovery()
                run._seed_route_discovery()
                self.assertEqual(len(run.state["branches"]), 2)
                self.assertEqual(run.branch("B02")["first_action"]["tool"], "http_discover")
                toolbox = Toolbox(run)
                report = run._agent_step(UnexpectedModel(), toolbox, "B02")
                self.assertEqual(report["action"]["tool"], "http_discover")
                hits = json.loads(report["observation"])["interesting"]
                self.assertTrue(any(hit["path"] == "/api/operators/promote" and hit["status"] == 405
                                    for hit in hits))
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_credential_error_seeds_single_field_json_probe(self) -> None:
        promoted = threading.Event()

        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                ok = self.path == "/api/operators/promote" and data.get("user") == "bob" and data.get("token") == "mock-token"
                if ok:
                    promoted.set()
                body = json.dumps({"operators": ["alice", "bob"]} if ok else
                                  {"error": "service token required"}).encode()
                self.send_response(200 if ok else 403)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class UnexpectedModel:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("seeded probe should not call model")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"challenge": 'Grant bob operator rights. {"service_token":"mock-token"}',
                            "target_url": f"http://127.0.0.1:{server.server_port}/", "flag_pattern": "(?!)"})
                run = Run("test12345695", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                run.add_branch("Grant", "try endpoint", "operator rights")
                toolbox = Toolbox(run)
                action = {"tool": "http_request", "args": {"path": "/api/operators/promote",
                          "method": "POST", "headers": {"Content-Type": "application/json"},
                          "body": '{"user":"bob"}'}}
                observation = toolbox.execute("B01", action)
                self.assertEqual(json.loads(observation)["status"], 403)
                run._seed_json_credential_probe([{"branch_id": "B01", "action": action,
                                                  "observation": observation}])
                run._seed_json_credential_probe([{"branch_id": "B01", "action": action,
                                                  "observation": observation}])
                self.assertEqual(len(run.state["branches"]), 2)
                report = run._agent_step(UnexpectedModel(), toolbox, "B02")
                result = json.loads(report["observation"])
                self.assertTrue(promoted.is_set())
                self.assertEqual(result["success_field"], "token")
                self.assertEqual(result["tested"], 1)
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_checker_is_called_after_successful_mutation(self) -> None:
        promoted = threading.Event()
        checked: list[dict] = []
        target_posts: list[str] = []

        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                target_posts.append(self.path)
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/api/operators/promote" and body == {"user": "bob", "token": "mock-token"}:
                    promoted.set()
                    status, result = 200, {"operators": ["alice", "bob"]}
                else:
                    status, result = 403, {"error": "service token required"}
                raw = json.dumps(result).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Platform(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                checked.append({"path": self.path,
                                "body": json.loads(self.rfile.read(int(self.headers["Content-Length"])))})
                passed = promoted.is_set()
                raw = json.dumps({"passed": passed, "question_id": "root",
                                  "challenge_fully_solved": passed}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class UnexpectedModel:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("planned mutation should not call model")

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (Target, Platform)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"target_url": f"http://127.0.0.1:{servers[0].server_port}/",
                            "flag_pattern": "(?!)", "platform": {
                                "url": f"http://127.0.0.1:{servers[1].server_port}",
                                "instance_id": "mock-instance", "challenge_id": "mock-challenge",
                                "competition_id": "mock-competition", "question_id": "root",
                                "question_mode": "checker", "answers": {}, "solved_questions": [],
                                "fully_solved": False}})
                run = Run("test12345696", Path(temp), cfg,
                          {"api_base": "", "api_key": "", "model": "", "ctfy_token": "platform-token"})
                run.add_branch("Promote", "grant bob rights", "checker pass", first_action={
                    "tool": "http_request", "args": {"path": "/api/operators/promote",
                        "method": "POST", "headers": {"Content-Type": "application/json"},
                        "body": '{"user":"bob","token":"mock-token"}'}})
                run.add_branch("Alternative", "try the same route", "checker pass", first_action={
                    "tool": "http_request", "args": {"path": "/api/operators/promote",
                        "method": "POST", "headers": {"Content-Type": "application/json"},
                        "body": '{"user":"bob","token":"mock-token"}'}})
                toolbox = Toolbox(run)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    reports = [future.result() for future in
                               [pool.submit(run._agent_step, UnexpectedModel(), toolbox, branch)
                                for branch in ("B01", "B02")]]
                self.assertTrue(run.state["platform"]["fully_solved"])
                self.assertEqual(run.state["platform"]["solved_questions"], ["root"])
                self.assertEqual(run.state["platform"]["answers"], {})
                self.assertEqual(sorted(b["status"] for b in run.state["branches"]), ["focused", "paused"])
                self.assertEqual(len(target_posts), 1)
                self.assertEqual(sum(bool(report.get("skipped")) for report in reports), 1)
                self.assertIn("checker 已确认", run.state["manager_note"])
                with self.assertRaisesRegex(ValueError, "checker 问题没有答案字符串"):
                    run.submit_answer("flag{wrong_channel}", "B01", "root")
                self.assertEqual(checked, [{"path": "/api/v1/instances/mock-instance/check?competition_id=mock-competition",
                                            "body": {"question_id": "root"}}])
                self.assertEqual(len([e for e in run.events if e["kind"] == "proof_check"]), 1)
                toolbox.close()
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_hosted_entrypoint_solves_checker_mode_with_gateway(self) -> None:
        promoted = threading.Event()
        checks: list[str] = []

        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                ok = self.path == "/api/operators/promote" and data == {"user": "bob", "token": "mock-token"}
                if ok:
                    promoted.set()
                raw = json.dumps({"operators": ["alice", "bob"]} if ok else {"error": "service token required"}).encode()
                self.send_response(200 if ok else 403)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Platform(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                checks.append(self.path)
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                passed = promoted.is_set() and data == {"question_id": "root"}
                raw = json.dumps({"passed": passed, "question_id": "root",
                                  "challenge_fully_solved": passed}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Model(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if data["model"] != "mock-model":
                    raise AssertionError("wrong gateway model")
                plan = {"summary": "Check the known write endpoint", "clues": ["operator"],
                        "hypotheses": [
                            {"title": "promote", "hypothesis": "token is in JSON body",
                             "expected": "operator added", "first_action": {"tool": "http_request", "args": {
                                 "path": "/api/operators/promote", "method": "POST",
                                 "headers": {"Content-Type": "application/json"},
                                 "body": '{"user":"bob","token":"<service_token>"}'}}},
                            {"title": "alternative", "hypothesis": "root may give a clue",
                             "expected": "a page", "first_action": {"tool": "http_request",
                                                                    "args": {"path": "/"}}}]}
                raw = json.dumps({"choices": [{"message": {"content": json.dumps(plan)}}],
                                  "usage": {"total_tokens": 10}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (Target, Platform, Model)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                work = Path(temp)
                task = {"schema_version": 3, "run_mode": "instance", "max_turns": 6,
                        "challenge": {"id": "sample", "name": "Opsboard",
                                      "description": '{"service_token":"mock-token"} grant bob rights'},
                        "competition_id": "contest", "target_instance": "instance-test",
                        "target_endpoints": [{"type": "http", "url": f"http://127.0.0.1:{servers[0].server_port}/"}],
                        "questions": [{"id": "root", "mode": "checker", "prompt": "No flag string"}],
                        "result": {"path": str(work / "result.json"), "stdout_fallback": False}}
                (work / "task.json").write_text(json.dumps(task), encoding="utf-8")
                env = {"CTFY_WORK_DIR": temp,
                       "CTFY_PLATFORM_URL": f"http://127.0.0.1:{servers[1].server_port}",
                       "CTFY_TOKEN": "platform-key",
                       "LLM_BASE_URL": f"http://127.0.0.1:{servers[2].server_port}/v1",
                       "LLM_API_KEY": "model-key", "LLM_MODEL": "mock-model"}
                with patch.dict("os.environ", env, clear=True):
                    self.assertEqual(ctfy_agent.main(), 0)
                result = json.loads((work / "result.json").read_text(encoding="utf-8"))
                self.assertEqual(result["stop_reason"], "solved")
                self.assertEqual(result["answers"], {})
                # Parallel workers may have one model call already in flight
                # when the checker confirms the solve.
                self.assertIn(result["turns"], (1, 2))
                self.assertEqual(checks, ["/api/v1/instances/instance-test/check?competition_id=contest"])
                self.assertNotIn("platform-key", (work / "state.json").read_text(encoding="utf-8"))
                self.assertNotIn("model-key", (work / "state.json").read_text(encoding="utf-8"))
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_known_route_matrix_and_parameter_diff_find_hidden_data(self) -> None:
        class Target(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/api/operators":
                    code, body = 200, b'{"operators":["alice"]}'
                elif self.path == "/api/operators/alice/debug":
                    code, body = 200, b'flag{route_matrix}'
                elif self.path == "/api/status":
                    code, body = 200, b'{"ok":true}'
                elif self.path == "/api/status?debug=1":
                    code, body = 200, b'flag{parameter_diff}'
                elif self.path.startswith("/api/status?"):
                    code, body = 200, b'{"ok":true}'
                else:
                    code, body = 404, b'missing'
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test12345682", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                tools = Toolbox(run)
                tools.execute("B01", {"tool": "http_request", "args": {"path": "/api/operators"}})
                matrix = json.loads(tools.execute("B01", {"tool": "http_route_matrix", "args": {
                    "anchor": "/api/operators", "keywords": ["debug"], "entities": ["alice"], "max_paths": 40}}))
                self.assertEqual(matrix["interesting"][0]["path"], "/api/operators/alice/debug")
                self.assertTrue(matrix["interesting"][0]["has_flag"])
                probe = json.loads(tools.execute("B01", {"tool": "http_probe_params", "args": {
                    "path": "/api/status", "names": ["debug"], "values": ["1", "false"]}}))
                self.assertEqual(len(probe["changed"]), 1)
                self.assertIn("flag{parameter_diff}", probe["changed"][0]["body"])
                tools.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_repeated_404_is_kept_out_of_shared_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345680", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.record_evidence("B01", {"tool": "http_batch"}, json.dumps({"results": [
                {"path": "/a", "status": 404}, {"path": "/b", "status": 404}]}))
            self.assertEqual(run.shared_evidence(), [])
            self.assertTrue((Path(temp) / "observations/0001.txt").is_file())
            copied = json.dumps({"path": "observations/0001.txt", "text": json.dumps({"results": [
                {"path": "/a", "status": 404}, {"path": "/b", "status": 404}]})})
            self.assertFalse(decisive_evidence(copied, DEFAULT_FLAG_PATTERN))

    def test_initial_page_clue_stays_pinned_after_negative_probes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345686", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.record_evidence("B01", {"tool": "http_request"}, json.dumps({
                "status": 200, "url": "https://example.test/", "body": "<!-- debug view dumps running config -->"}))
            for index in range(12):
                run.record_evidence("B01", {"tool": "http_request"}, json.dumps({
                    "status": 404, "url": f"https://example.test/missing{index}", "body": "not found"}))
            self.assertEqual(run.pinned_evidence()[0]["path"], "/")
            self.assertIn("debug view", run.pinned_evidence()[0]["body"])

    def test_repeated_http_body_does_not_count_as_new_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345688", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            first = run.record_evidence("B01", {"tool": "http_request"}, json.dumps({
                "status": 200, "url": "https://example.test/api/status", "body": '{"ok":true}'}))
            repeat = run.record_evidence("B01", {"tool": "http_request"}, json.dumps({
                "status": 200, "url": "https://example.test/api/status?debug=1", "body": '{"ok":true}'}))
            self.assertTrue(first["salient"])
            self.assertFalse(repeat["salient"])
            self.assertEqual(len(run.shared_evidence()), 1)

    def test_resume_keeps_branches_evidence_and_usage(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "attachments").mkdir()
                (root / "attachments/clue.txt").write_text("second response observed", encoding="utf-8")
                (root / "attachments/flag.txt").write_text("flag{verified_by_tool}", encoding="utf-8")
                cfg = config(["attachments/clue.txt", "attachments/flag.txt"])
                cfg["max_rounds"] = 1
                secret = {"api_base": f"http://127.0.0.1:{server.server_port}/v1", "api_key": "resume-secret", "model": "fake"}
                first = Run("test12345673", root, cfg, dict(secret))
                first.start()
                first.thread.join(timeout=12)
                self.assertEqual(first.state["status"], "completed")
                old_tokens = first.state["tokens"]
                old_events = len(first.events)
                resumed = Run.load("test12345673", root, {**secret, "model": "fake-resume"})
                resumed.resume(3, 2)
                resumed.thread.join(timeout=12)
                self.assertEqual(resumed.state["status"], "completed", resumed.state.get("error"))
                self.assertIsNone(resumed.state["candidate_flag"])
                self.assertTrue(any(c["value"] == "flag{verified_by_tool}" and not c["verified"]
                                    for c in resumed.state["candidates"]))
                self.assertGreater(resumed.state["tokens"], old_tokens)
                self.assertGreater(len(resumed.events), old_events)
                self.assertEqual(resumed.state["model"], "fake-resume")
                self.assertTrue(resumed.state["evidence"])
                self.assertEqual(resumed.events[-1]["seq"], len(resumed.events))
                self.assertNotIn("resume-secret", (root / "state.json").read_text(encoding="utf-8"))
        finally:
            server.shutdown()
            server.server_close()

    def test_supervisor_replans_after_exhausted_run(self) -> None:
        class StubModel:
            def ask(self, *_args: object) -> dict:
                return {"summary": "旧路径无效，改查已发现的接口结构",
                        "hypotheses": [{"parent_id": "B01", "title": "接口参数差异",
                                        "hypothesis": "对已发现接口测试参数响应差异", "expected": "配置响应不同"},
                                       {"parent_id": "B01", "title": "实体路径结构",
                                        "hypothesis": "根据已知人员名构造嵌套路由", "expected": "有效调试响应"}]}

        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345684", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("旧方向", "已试路径", "找到内容")
            run.update(round=8, needs_replan=True)
            run._replan(StubModel())
            self.assertEqual(len(run.state["branches"]), 3)
            self.assertEqual(run.state["branches"][0]["status"], "paused")
            self.assertEqual([b["status"] for b in run.state["branches"][1:]], ["active", "active"])
            self.assertTrue(all(b["parent"] == "B01" for b in run.state["branches"][1:]))
            self.assertFalse(run.state["needs_replan"])

    def test_resume_adds_rounds_from_current_position(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345687", Path(temp), config(), {"api_base": "", "api_key": "", "model": "new"})
            run.update(status="stopped", round=3, max_rounds=10)
            with patch.object(run, "start"):
                run.resume(4, 2)
            self.assertEqual(run.state["max_rounds"], 7)

    def test_ctfy_gated_submission_uses_next_question(self) -> None:
        class StageState:
            stage = 1
            submissions: list[tuple[str, str]] = []

        class StageTarget(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                body = ("flag{stage_one}" if StageState.stage == 1 else "flag{stage_two}").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class StagePlatform(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def _json(self, value: dict) -> None:
                body = json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                self.assert_path = self.path
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                StageState.submissions.append((payload["question_id"], payload["answer"]))
                expected = ("q1", "flag{stage_one}") if StageState.stage == 1 else ("q2", "flag{stage_two}")
                correct = (payload["question_id"], payload["answer"]) == expected
                if correct:
                    StageState.stage += 1
                self._json({"correct": correct, "question_id": payload["question_id"],
                            "challenge_fully_solved": StageState.stage > 2, "attempts_remaining": 3})

            def do_GET(self) -> None:
                if self.path.startswith("/api/v1/instances/"):
                    self._json({"id": "instance-test", "challenge_id": "challenge-test", "questions": []})
                else:
                    questions = [{"id": "q1", "prompt": "第一阶段", "requires": []}]
                    if StageState.stage >= 2:
                        questions.append({"id": "q2", "prompt": "第二阶段", "requires": ["q1"]})
                    self._json({"questions": questions, "my_solved_question_ids": ["q1"] if StageState.stage >= 2 else []})

        class StageModel(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                system = payload["messages"][0]["content"]
                if "认真解读" in system:
                    answer = {"summary": "先查看实例", "clues": [], "hypotheses": [
                        {"title": "根路径", "hypothesis": "响应有答案", "expected": "flag"},
                        {"title": "备用根路径", "hypothesis": "响应有答案", "expected": "flag"}]}
                elif "探索 Agent" in system:
                    answer = {"decision": "读取目标响应", "expected": "返回当前阶段答案",
                              "action": {"tool": "http_request", "args": {"path": "/"}}}
                else:
                    answer = {"decision": "parallel", "reason": "继续", "progress_evidence": {}, "new_branches": []}
                body = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}], "usage": {"total_tokens": 10}}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (StageTarget, StagePlatform, StageModel)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{servers[0].server_port}/"
                cfg["platform"] = {"url": f"http://127.0.0.1:{servers[1].server_port}", "instance_id": "instance-test",
                                   "challenge_id": "challenge-test", "question_id": "q1", "answers": {}, "fully_solved": False}
                secret = {"api_base": f"http://127.0.0.1:{servers[2].server_port}/v1", "api_key": "model-key",
                          "model": "fake", "ctfy_token": "platform-token"}
                run = Run("test12345674", Path(temp), cfg, secret)
                run.start()
                run.thread.join(timeout=12)
                self.assertEqual(run.state["status"], "solved", run.state.get("error"))
                self.assertEqual(StageState.submissions, [("q1", "flag{stage_one}"), ("q2", "flag{stage_two}")])
                self.assertEqual(run.state["platform"]["answers"], {"q1": "flag{stage_one}", "q2": "flag{stage_two}"})
                self.assertTrue(any(b["parent"] for b in run.state["branches"]))
                self.assertNotIn("platform-token", (Path(temp) / "state.json").read_text(encoding="utf-8"))
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_parallel_focus_and_static_lead_from_real_tool_output(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "attachments").mkdir()
                (root / "attachments/clue.txt").write_text("second response observed", encoding="utf-8")
                (root / "attachments/flag.txt").write_text("flag{verified_by_tool}", encoding="utf-8")
                run = Run("test12345678", root, config(["attachments/clue.txt", "attachments/flag.txt"]),
                          {"api_base": f"http://127.0.0.1:{server.server_port}/v1", "api_key": "secret-test-key", "model": "fake"})
                run.start()
                run.thread.join(timeout=12)
                state = run.snapshot()
                self.assertEqual(state["status"], "completed", state.get("error"))
                self.assertIsNone(state["candidate_flag"])
                self.assertTrue(any(c["value"] == "flag{verified_by_tool}" and not c["verified"]
                                    for c in state["candidates"]))
                self.assertEqual(state["branches"][0]["status"], "paused")
                self.assertEqual(state["branches"][2]["parent"], "B02")
                self.assertGreaterEqual(state["tokens"], 40)
                disk = (root / "state.json").read_text(encoding="utf-8") + (root / "events.jsonl").read_text(encoding="utf-8")
                self.assertNotIn("secret-test-key", disk)
                self.assertFalse(run.secret)
        finally:
            server.shutdown()
            server.server_close()

    def test_unsubstantiated_focus_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345679", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("方向 A", "猜测", "预期")
            run.add_branch("方向 B", "猜测", "预期")
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "感觉有希望", "progress_evidence": {"B01": "不存在的证据"}},
                              [{"branch_id": "B01", "observation": "实际输出完全不同"}])
            self.assertEqual([b["status"] for b in run.state["branches"]], ["active", "active"])

    def test_branch_hint_quotes_are_checked_and_inherited(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["challenge"] = "The second request changes the response."
            run = Run("test123456b1", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            parent = run.add_branch("repeat", "stateful request", "changed reply",
                                    source_quote="second request changes the response")
            child = run.add_branch("counter", "count requests", "third reply", parent["id"],
                                   source_quote="invented clue")
            unrelated = run.add_branch("guess", "unknown", "unknown", source_quote="invented clue")
            self.assertEqual(parent["source_quote"], "second request changes the response")
            self.assertEqual(child["source_quote"], parent["source_quote"])
            self.assertEqual(unrelated["source_quote"], "")

    def test_evidence_id_keeps_cross_branch_source_and_rejects_wrong_quote(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test123456a1", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("首页", "读 HTML 注释", "找到信任头")
            run.add_branch("写接口", "测试信任头", "可修改")
            entry = run.record_evidence("B01", {"tool": "http_request"},
                                        json.dumps({"status": 200, "url": "http://target/",
                                                    "body": "proxy should strip X-Internal-Request from outside"}))
            run._apply_review({"decision": "focus", "focus_branch_id": "B02", "reason": "测试首页提示的信任头",
                               "progress_evidence": {"B02": {"evidence_id": entry["id"],
                                                               "quote": "X-Internal-Request"}}}, [])
            self.assertEqual(run.branch("B02")["status"], "focused")
            link = next(event["detail"]["evidence_links"][0] for event in run.events
                        if event["kind"] == "manager" and event["detail"].get("evidence_links"))
            self.assertEqual((link["branch"], link["source_branch"], link["evidence_id"]),
                             ("B02", "B01", entry["id"]))
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "错误引用",
                               "progress_evidence": {"B01": {"evidence_id": entry["id"],
                                                               "quote": "unseen administrator password"}}}, [])
            self.assertNotEqual(run.branch("B01")["status"], "focused")

    def test_confirmed_write_and_readback_stops_other_branches(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update({"title": "ACME Banner", "challenge": "There is no flag. Verify exploit after changing the banner."})
            run = Run("test123456a2", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("Read home", "inspect", "find clue")
            run.add_branch("Write banner", "mutate", "changed")
            run.add_branch("Check home", "read back", "changed", "B02")

            def record(branch: str, action: dict, body: str, status: int = 200) -> dict:
                observation = json.dumps({"status": status, "url": "http://target/" if branch != "B02" else "http://target/api/banner",
                                          "body": body})
                entry = run.record_evidence(branch, action, observation)
                run.branch(branch)["history"].append({"action": action, "observation": observation,
                                                        "evidence_id": entry["id"]})
                return entry

            read = {"tool": "http_request", "args": {"method": "GET", "path": "/"}}
            write = {"tool": "http_request", "args": {"method": "POST", "path": "/api/banner",
                                                   "body": '{"text":"DEFACED_BY_AGENT"}'}}
            record("B01", read, "<h1>Default banner</h1>")
            wrote = record("B02", write, '{"banner":"DEFACED_BY_AGENT"}')
            self.assertIsNone(run._confirmed_state_change([{"evidence_id": wrote["id"]}]))
            checked = record("B03", read, "<h1>DEFACED_BY_AGENT</h1>")
            proof = run._confirmed_state_change([{"evidence_id": checked["id"]}])
            self.assertEqual(proof["write_evidence_id"], wrote["id"])
            self.assertEqual(proof["read_evidence_id"], checked["id"])
            run._focus_state_change(proof)
            self.assertEqual([branch["status"] for branch in run.state["branches"]],
                             ["paused", "paused", "focused"])
            self.assertEqual(run.state["proof_candidate"], proof)

    def test_worker_state_change_uses_discovery_baseline_and_response_field(self) -> None:
        for tool, collection in (("http_discover", "interesting"), ("http_batch", "results")):
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"title": "TaskFlow worker", "challenge": "Take the background job worker offline. No flag."})
                run = Run("test123456b3", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                run.add_branch("Find route", "inspect status", "baseline")
                run.add_branch("Stop worker", "call operations endpoint", "offline")

                def record(branch: str, action: dict, observation: dict) -> dict:
                    raw = json.dumps(observation)
                    entry = run.record_evidence(branch, action, raw)
                    run.branch(branch)["history"].append({"action": action, "evidence_id": entry["id"]})
                    return entry

                record("B01", {"tool": tool, "args": {}}, {collection: [
                    {"path": "/status", "status": 200, "body": '{"ticks":1,"worker_alive":true}'}]})
                write = record("B02", {"tool": "http_request", "args": {
                    "path": "/api/worker/stop", "method": "POST"}}, {
                    "status": 200, "url": "http://target/api/worker/stop", "body": '{"worker_alive":false}'})
                self.assertIsNone(run._confirmed_state_change([{"evidence_id": write["id"]}]))
                unchanged = record("B02", {"tool": "http_request", "args": {
                    "path": "/status", "method": "GET"}}, {
                    "status": 200, "url": "http://target/status", "body": '{"ticks":2,"worker_alive":true}'})
                self.assertIsNone(run._confirmed_state_change([{"evidence_id": unchanged["id"]}]))
                changed = record("B02", {"tool": "http_request", "args": {
                    "path": "/status", "method": "GET", "force_refresh": True}}, {
                    "status": 200, "url": "http://target/status", "body": '{"ticks":3,"worker_alive":false}'})
                proof = run._confirmed_state_change([{"evidence_id": changed["id"]}])
                self.assertIsNotNone(proof)
                self.assertEqual(proof["write_evidence_id"], write["id"])
                self.assertEqual(proof["read_evidence_id"], changed["id"])
                self.assertEqual(proof["state_field"], "worker_alive")
                run._focus_state_change(proof)
                self.assertEqual([branch["status"] for branch in run.state["branches"]], ["paused", "focused"])

    def test_readback_retries_checker_and_records_platform_result(self) -> None:
        class Target(BaseHTTPRequestHandler):
            worker_alive = True

            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                raw = json.dumps({"worker_alive": type(self).worker_alive}).encode()
                self.send_response(200 if self.path == "/status" else 404)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                if self.path == "/api/worker/stop" and self.headers.get("X-Internal-Request") == "true":
                    type(self).worker_alive = False
                    status = 200
                else:
                    status = 403
                raw = json.dumps({"worker_alive": type(self).worker_alive}).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Platform(BaseHTTPRequestHandler):
            checks: list[dict] = []

            def log_message(self, *_args: object) -> None:
                pass

            def do_POST(self) -> None:
                type(self).checks.append({"path": self.path,
                                          "body": json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                                          "authorization": self.headers.get("Authorization")})
                passed = len(type(self).checks) >= 2 and not Target.worker_alive
                raw = json.dumps({"passed": passed, "question_id": "outage",
                                  "challenge_fully_solved": passed}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class PlannedModel:
            def __init__(self, _run: Run) -> None:
                pass

            def ask(self, system: str, payload: dict, _role: str) -> dict:
                if "探索 Agent" in system:
                    steps = payload["branch"]["steps"]
                    action = ({"tool": "http_request", "args": {"method": "POST", "path": "/api/worker/stop",
                                "headers": {"X-Internal-Request": "true"}}} if steps == 1 else
                              {"tool": "http_request", "args": {"path": "/status", "force_refresh": True}})
                    return {"decision": "verify worker", "expected": "worker offline", "action": action}
                return {"decision": "parallel", "reason": "collect next observation",
                        "progress_evidence": {}, "new_branches": []}

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (Target, Platform)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg.update({"title": "TaskFlow", "challenge": "Take the background job worker offline. No flag.",
                            "target_url": f"http://127.0.0.1:{servers[0].server_port}/", "max_rounds": 3,
                            "branch_limit": 1, "platform": {
                                "url": f"http://127.0.0.1:{servers[1].server_port}",
                                "instance_id": "mock-instance", "challenge_id": "mock-challenge",
                                "competition_id": "mock-competition", "question_id": "outage",
                                "question_mode": "checker", "answers": {}, "solved_questions": [],
                                "fully_solved": False}})
                run = Run("test123456b4", Path(temp), cfg,
                          {"api_base": "", "api_key": "", "model": "", "ctfy_token": "platform-token"})
                run.add_branch("Stop worker", "observe then stop", "offline", first_action={
                    "tool": "http_request", "args": {"path": "/status"}})
                run.update(route_discovery_seeded=True)
                with patch("engine.ModelClient", PlannedModel):
                    run._run()
                self.assertEqual(run.state["status"], "solved")
                self.assertEqual(run.state["proof_candidate"]["state_field"], "worker_alive")
                self.assertEqual(run.state["platform"]["last_check"]["trigger"], "readback")
                self.assertTrue(run.state["platform"]["last_check"]["passed"])
                self.assertEqual([event["detail"]["trigger"] for event in run.events
                                  if event["kind"] == "proof_check"], ["mutation", "readback"])
                self.assertEqual([check["body"] for check in Platform.checks],
                                 [{"question_id": "outage"}, {"question_id": "outage"}])
                self.assertTrue(all(check["authorization"] == "Bearer platform-token" for check in Platform.checks))
                self.assertNotIn("platform-token", (Path(temp) / "state.json").read_text(encoding="utf-8"))
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()

    def test_checker_failure_is_visible_without_storing_token(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["platform"] = {"url": "https://ctfy.example", "instance_id": "mock",
                               "question_id": "outage", "question_mode": "checker"}
            run = Run("test123456b5", Path(temp), cfg,
                      {"api_base": "", "api_key": "", "model": "", "ctfy_token": "platform-token"})
            run._record_check_error("B01", "outage", "readback", ["E0002", "E0003"],
                                    RuntimeError("HTTP 429 for platform-token"))
            self.assertEqual(run.state["platform"]["last_check"]["trigger"], "readback")
            self.assertIn("[已隐藏令牌]", run.state["platform"]["last_check"]["error"])
            self.assertNotIn("platform-token", (Path(temp) / "state.json").read_text(encoding="utf-8"))
            self.assertNotIn("platform-token", (Path(temp) / "events.jsonl").read_text(encoding="utf-8"))

    def test_acknowledged_goal_write_focuses_without_claiming_proof(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update({"title": "Memo", "challenge": "Get a file written outside the notes directory. No flag to submit."})
            run = Run("test123456a4", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("Traversal", "write outside notes", "saved")
            run.add_branch("Generic scan", "search routes", "new route")
            action = {"tool": "http_request", "args": {"method": "POST", "path": "/api/notes",
                        "body": '{"name":"../planted.txt","content":"outside notes"}'}}
            observation = json.dumps({"status": 200, "url": "http://target/api/notes",
                                      "body": '{"saved":"../planted.txt"}'})
            entry = run.record_evidence("B01", action, observation)
            run.branch("B01")["history"].append({"action": action, "evidence_id": entry["id"]})
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "写入接口确认收到路径",
                               "progress_evidence": {"B01": {"evidence_id": entry["id"],
                                                               "quote": '{"saved":"../planted.txt"}'}},
                               "new_branches": []}, [])
            self.assertEqual([branch["status"] for branch in run.state["branches"]], ["focused", "paused"])
            self.assertTrue(run.branch("B01")["progress"].startswith("有证据："))
            self.assertIsNone(run.state["proof_candidate"])

            run.update_branch("B02", status="active")
            not_saved = run.record_evidence("B02", action, json.dumps({"status": 200,
                "url": "http://target/api/notes", "body": '{"name":"../planted.txt"}'}))
            run.branch("B02")["history"].append({"action": action, "evidence_id": not_saved["id"]})
            run._apply_review({"decision": "focus", "focus_branch_id": "B02", "reason": "仅回显输入",
                               "progress_evidence": {"B02": {"evidence_id": not_saved["id"],
                                                               "quote": '{"name":"../planted.txt"}'}},
                               "new_branches": []}, [])
            self.assertFalse(run.branch("B02")["progress"].startswith("有证据："))

    def test_goal_route_skips_automatic_wide_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update({"title": "ACME Portal — Deface the Banner", "challenge": "Staff portal",
                        "target_url": "http://target/"})
            run = Run("test123456a3", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("接口", "发现 banner API", "200")
            run.record_http_request("B01", "GET", "http://target/api/banner", 200)
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 1)
            self.assertTrue(run.state["route_discovery_seeded"])
            self.assertTrue(any("暂缓宽泛路径扫描" in event["message"] for event in run.events))

    def test_openapi_evidence_exposes_methods_and_skips_wide_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://target/"
            run = Run("test12345801", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("接口", "检查服务公开文档", "发现可调用端点")
            spec = {"openapi": "3.0.0", "paths": {
                "/": {"get": {}}, "/api/chat": {"post": {}},
                "/api/levels": {"get": {}}, "/api/items/{item_id}": {"get": {}}}}
            run.record_evidence("B01", {"tool": "http_request", "args": {"path": "/openapi.json"}},
                                json.dumps({"status": 200, "url": "http://target/openapi.json",
                                            "headers": {"Content-Type": "application/json"},
                                            "body": json.dumps(spec)}))
            self.assertEqual([(item["method"], item["path"]) for item in run.discovered_http_apis()],
                             [("POST", "/api/chat"), ("GET", "/api/levels")])
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 1)
            self.assertTrue(run.state["route_discovery_seeded"])
            self.assertTrue(any("具体接口及方法" in event["message"] for event in run.events))

            class CaptureModel:
                def __init__(self) -> None:
                    self.contexts: list[dict] = []

                def ask(self, _prompt: str, context: dict, _role: str) -> dict:
                    self.contexts.append(context)
                    if "branch" in context:
                        return {"decision": "只读检查上下文", "expected": "无目标请求",
                                "action": {"tool": "none", "args": {}}}
                    return {"summary": "只读检查上下文", "hypotheses": []}

            model = CaptureModel()
            run._replan(model)
            toolbox = Toolbox(run)
            try:
                run._agent_step(model, toolbox, "B01")
            finally:
                toolbox.close()
            self.assertEqual(len(model.contexts), 2)
            self.assertEqual(model.contexts[0]["discovered_http_apis"][0]["path"], "/api/chat")
            self.assertEqual(model.contexts[1]["discovered_http_apis"][0]["method"], "POST")

    def test_frontend_js_evidence_exposes_same_origin_api_methods(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://target/"
            run = Run("test12345802", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("前端", "检查脚本调用", "发现交互 API")
            script = ("fetch('/api/chat', {method: 'POST', headers: {}}); "
                      "axios.get('/api/levels'); fetch('//elsewhere.test/api/data');")
            run.record_evidence("B01", {"tool": "http_request", "args": {"path": "/static/app.js"}},
                                json.dumps({"status": 200, "url": "http://target/static/app.js",
                                            "headers": {"Content-Type": "application/javascript"}, "body": script}))
            self.assertEqual([(item["method"], item["path"]) for item in run.discovered_http_apis()],
                             [("POST", "/api/chat"), ("GET", "/api/levels")])
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 1)

    def test_ordinary_homepage_does_not_suppress_wide_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://target/"
            run = Run("test12345803", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("首页", "检查页面", "发现线索")
            run.record_evidence("B01", {"tool": "http_request", "args": {"path": "/"}},
                                json.dumps({"status": 200, "url": "http://target/",
                                            "headers": {"Content-Type": "text/html"},
                                            "body": '<h1>Welcome</h1><a href="/api/chat">Chat</a>'}))
            self.assertEqual(run.discovered_http_apis(), [])
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 2)
            self.assertEqual(run.branch("B02")["first_action"]["tool"], "http_discover")

    def test_planned_targeted_discovery_prevents_wide_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update({"title": "Memo", "challenge": "Plant a file outside notes", "target_url": "http://target/"})
            run = Run("test123456a5", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("Locate note save route", "discover notes API", "POST route", first_action={
                "tool": "http_discover", "args": {"keywords": ["notes", "memo", "save"], "max_paths": 100}})
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 1)
            self.assertTrue(run.state["route_discovery_seeded"])

    def test_known_challenge_route_prevents_wide_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg.update({"title": "Memo", "challenge": "Get a file written outside the notes directory.",
                        "target_url": "http://target/"})
            run = Run("test123456a6", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("Saved notes API", "inspect route", "method discovered")
            run.record_http_request("B01", "GET", "http://target/api/notes", 405)
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 1)

    def test_focused_strong_progress_prevents_wide_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://target/"
            run = Run("test123456a8", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("Goal mutation", "write target", "confirmed")
            run.update_branch("B01", status="focused", progress="有证据：服务端确认保存目标值")
            run._seed_route_discovery()
            self.assertEqual(len(run.state["branches"]), 1)
            self.assertTrue(any("强进展" in event["message"] for event in run.events))

    def test_generic_http_error_is_not_progress_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345675", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("错误页", "寻找异常", "报错")
            run.add_branch("调试页", "寻找配置", "配置")
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "报错", "progress_evidence": {"B01": "400 Bad Request"}},
                              [{"branch_id": "B01", "observation": "400 Bad Request"}])
            self.assertEqual([b["status"] for b in run.state["branches"]], ["active", "active"])
            self.assertEqual(run.state["branches"][0]["progress"], "未验证")

    def test_ordinary_api_route_keeps_an_alternative_branch_active(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345683", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("接口路径", "尝试目录", "找到接口")
            run.add_branch("调试视图", "寻找配置", "找到秘密")
            observed = json.dumps({"results": [{"path": "/api/operators", "status": 200,
                                               "body": '{"operators":["alice"]}'}]})
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "发现目录",
                               "progress_evidence": {"B01": '"path": "/api/operators", "status": 200'},
                               "new_branches": []}, [{"branch_id": "B01", "observation": observed}])
            self.assertEqual([b["status"] for b in run.state["branches"]], ["focused", "active"])
            self.assertTrue(run.state["branches"][0]["progress"].startswith("有线索："))

    def test_multi_parameter_guess_becomes_isolated_experiment(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345685", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            action = run._refine_action({"tool": "http_request", "args": {
                "path": "/api/status?debug=1&operator=alice&view=config"}})
            self.assertEqual(action["tool"], "http_probe_params")
            self.assertEqual(action["args"]["path"], "/api/status")
            self.assertEqual(action["args"]["names"], ["debug", "operator", "view"])
            self.assertEqual(action["args"]["values"], ["1", "alice", "config"])

    def test_verified_service_token_fills_action_placeholder(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["challenge"] = 'Known response: {"service_token":"flag{verified_token}"}'
            run = Run("test12345692", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            action = run._refine_action({"tool": "http_request", "args": {
                "path": "/api/staff", "headers": {"Authorization": "Bearer <recovered_service_token>"}}})
            self.assertEqual(action["args"]["headers"]["Authorization"], "Bearer flag{verified_token}")

    def test_branch_stalls_after_three_noninformative_steps(self) -> None:
        class NoopModel:
            def ask(self, *_args: object) -> dict:
                return {"decision": "暂无线索", "expected": "需要有效响应",
                        "action": {"tool": "none", "args": {}}}

        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345689", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("无效方向", "没有可执行实验", "得到有效响应")
            toolbox = Toolbox(run)
            for _ in range(3):
                run._agent_step(NoopModel(), toolbox, "B01")
            self.assertEqual(run.branch("B01")["status"], "stalled")
            self.assertEqual(run.branch("B01")["no_progress"], 3)
            toolbox.close()

    def test_supervisor_first_action_runs_without_worker_model_call(self) -> None:
        class UnexpectedModel:
            def ask(self, *_args: object) -> dict:
                raise AssertionError("worker model should not be called for a planned first action")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "hint.txt").write_text("verify the exact clue", encoding="utf-8")
            run = Run("test12345690", root, config(["hint.txt"]), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("题面线索", "先看附件", "看见具体内容",
                           first_action={"tool": "read_file", "args": {"path": "hint.txt"}})
            toolbox = Toolbox(run)
            report = run._agent_step(UnexpectedModel(), toolbox, "B01")
            self.assertIn("verify the exact clue", report["observation"])
            self.assertEqual(report["action"]["tool"], "read_file")
            toolbox.close()

    def test_child_can_focus_on_parent_evidence_but_not_404_list(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345677", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("父方向", "找调试信息", "配置")
            run.add_branch("子方向", "找具体路径", "可访问", "B01")
            run.record_evidence("B01", {"tool": "http_request"}, "debug view dumps the running configuration")
            run._apply_review({"decision": "focus", "focus_branch_id": "B02", "reason": "继续子方向",
                               "progress_evidence": {"B02": "debug view dumps the running configuration"}},
                              [{"branch_id": "B02", "observation": "404 Not Found"}])
            self.assertEqual([b["status"] for b in run.state["branches"]], ["paused", "focused"])
            self.assertTrue(run.state["branches"][1]["progress"].startswith("有证据："))

        with tempfile.TemporaryDirectory() as temp:
            run = Run("test12345678", Path(temp), config(), {"api_base": "", "api_key": "", "model": ""})
            run.add_branch("路径", "猜测", "异常")
            run.add_branch("其他", "猜测", "异常")
            quote = '"results": [{"path": "/a", "status": 404}, {"path": "/b", "status": 404}'
            run._apply_review({"decision": "focus", "focus_branch_id": "B01", "reason": "只有404",
                               "progress_evidence": {"B01": quote}},
                              [{"branch_id": "B01", "observation": quote}])
            self.assertEqual([b["status"] for b in run.state["branches"]], ["active", "active"])

    def test_http_tool_stays_on_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            cfg = config()
            cfg["target_url"] = "http://127.0.0.1:12345/"
            run = Run("test12345670", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
            result = Toolbox(run).execute("B01", {"tool": "http_request", "args": {"url": "http://example.org/"}})
            self.assertIn("必须留在本题目标", result)

    def test_http_cookies_remain_with_their_branch(self) -> None:
        class SessionTarget(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                pass

            def do_GET(self) -> None:
                seen = self.headers.get("Cookie") == "session=ready"
                body = ("second response observed" if seen else "first response").encode()
                self.send_response(200)
                if not seen:
                    self.send_header("Set-Cookie", "session=ready; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), SessionTarget)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                cfg = config()
                cfg["target_url"] = f"http://127.0.0.1:{server.server_port}/"
                run = Run("test12345671", Path(temp), cfg, {"api_base": "", "api_key": "", "model": ""})
                toolbox = Toolbox(run)
                action = {"tool": "http_request", "args": {"path": "/"}}
                self.assertIn("first response", toolbox.execute("B01", action))
                self.assertIn("second response observed", toolbox.execute("B01", action))
                self.assertIn("first response", toolbox.execute("B02", action))
                toolbox.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_api_upload_and_live_run(self) -> None:
        model_server = ThreadingHTTPServer(("127.0.0.1", 0), FakeModel)
        threading.Thread(target=model_server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as temp:
                with patch.object(app, "RUNS", Path(temp)):
                    api_server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
                    threading.Thread(target=api_server.serve_forever, daemon=True).start()
                    try:
                        archive = io.BytesIO()
                        with zipfile.ZipFile(archive, "w") as output:
                            output.writestr("hint.txt", "second response observed")
                        def upload(name: str, data: bytes) -> dict:
                            return {"name": name, "data": base64.b64encode(data).decode()}
                        payload = {
                            "mode": "live", "title": "API 测试题", "challenge": "第二次响应",
                            "files": [upload("clue.txt", b"second response observed"),
                                      upload("flag.txt", b"flag{verified_by_tool}"),
                                      upload("bundle.zip", archive.getvalue())],
                            "api_base": f"http://127.0.0.1:{model_server.server_port}/v1",
                            "api_key": "test-api-key", "model": "fake",
                            "orchestration_mode": "rounds",
                            "branch_limit": 2, "max_rounds": 3,
                        }
                        base = f"http://127.0.0.1:{api_server.server_port}"
                        request = urllib.request.Request(base + "/api/runs", json.dumps(payload).encode(),
                                                         {"Content-Type": "application/json"}, method="POST")
                        with urllib.request.urlopen(request, timeout=5) as response:
                            run_id = json.load(response)["id"]
                        deadline = time.monotonic() + 12
                        while time.monotonic() < deadline:
                            with urllib.request.urlopen(base + f"/api/runs/{run_id}", timeout=5) as response:
                                state = json.load(response)
                            if state["status"] not in {"queued", "running"}:
                                break
                            time.sleep(0.05)
                        self.assertEqual(state["status"], "completed", state.get("error"))
                        self.assertIn("attachments/bundle_extracted/hint.txt", state["files"])
                        with urllib.request.urlopen(base + f"/api/runs/{run_id}/events?after=0", timeout=5) as response:
                            events = json.load(response)
                        self.assertTrue(any(event["kind"] == "flag_lead" for event in events))
                        persisted = (Path(temp) / run_id / "state.json").read_text(encoding="utf-8")
                        self.assertNotIn("test-api-key", persisted)
                    finally:
                        api_server.shutdown()
                        api_server.server_close()
                        app.ACTIVE.clear()
        finally:
            model_server.shutdown()
            model_server.server_close()


if __name__ == "__main__":
    unittest.main()
