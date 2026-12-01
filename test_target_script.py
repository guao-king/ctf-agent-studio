"""Target script must preserve one dynamic session and trust only target bytes."""

import json
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import engine
import target_script
from engine import DEFAULT_FLAG_PATTERN, Run, Toolbox


class DynamicHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.counter_lock:
            self.server.connections += 1
            number = self.server.connections * 17
        self.request.settimeout(3)
        self.request.sendall(f"number={number}\n".encode())
        answer = self.request.recv(100)
        self.server.answers.append((number, answer))
        self.request.sendall(b"flag{same_session_ok}\n" if answer == f"{number * 3}\n".encode()
                             else b"wrong session\n")


class NegativeHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"NO FLAG\n")


def server_context(handler):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    server.connections = 0
    server.answers = []
    server.counter_lock = threading.Lock()
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    return server, worker


class TargetScriptTests(unittest.TestCase):
    def test_dynamic_read_compute_send_keeps_one_connection(self):
        server, worker = server_context(DynamicHandler)
        try:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                code = ("prompt = session.recvline()\n"
                        "n = int(prompt.split(b'=')[1])\n"
                        "session.sendline(str(n * 3))\n"
                        "print(session.recvline())\n")
                result = target_script.run_for_test(
                    root, f"tcp://127.0.0.1:{server.server_address[1]}",
                    code, DEFAULT_FLAG_PATTERN)
                self.assertEqual(result["connections"], 1)
                self.assertEqual(server.connections, 1)
                self.assertEqual(server.answers, [(17, b"51\n")])
                self.assertEqual(result["flag_candidates"], ["flag{same_session_ok}"])
                self.assertIn(b"flag{same_session_ok}",
                              (root / result["responses"][0]["raw_path"]).read_bytes())
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_script_printed_fake_flag_is_not_target_evidence(self):
        server, worker = server_context(NegativeHandler)
        try:
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                result = target_script.run_for_test(
                    root, f"tcp://127.0.0.1:{server.server_address[1]}",
                    "print('flag{forged_answer}')\nprint(session.recvline())\n",
                    DEFAULT_FLAG_PATTERN)
                self.assertEqual(result["flag_candidates"], [])
                self.assertNotIn("flag{forged_answer}", json.dumps(result))
                self.assertNotIn("flag{forged_answer}",
                                 (root / result["script_log_path"]).read_text(encoding="utf-8"))
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_runtime_supports_large_integer_conversion(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            result = target_script.run_for_test(
                root, "tcp://127.0.0.1:1",
                "print(len(str(10**5000)))\n", DEFAULT_FLAG_PATTERN)
            self.assertEqual(result["exit_code"], 0)
            self.assertIn("5001", (root / result["script_log_path"]).read_text(encoding="utf-8"))

    def test_offline_python_supports_large_integer_conversion(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = {"title": "fixture", "challenge": "fixture", "target_url": "tcp://127.0.0.1:1",
                      "files": [], "mode": "live", "execution_mode": "local", "docker_image": "none",
                      "branch_limit": 1, "max_rounds": 2, "max_minutes": 1,
                      "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("bigint-test", root, config, {"model": "mock"})
            result = json.loads(Toolbox(run)._python({"code": "print(len(str(10**5000)))"}))
            self.assertEqual(result["exit_code"], 0)
            self.assertIn("5001", result["stdout"])

    def test_supervisor_blocks_overlapping_static_read_across_branches(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "analysis").mkdir()
            (root / "analysis" / "report.txt").write_text("A" * 10000)
            config = {"title": "fixture", "challenge": "fixture", "target_url": "tcp://127.0.0.1:1",
                      "files": [], "mode": "live", "execution_mode": "disabled", "docker_image": "none",
                      "branch_limit": 2, "max_rounds": 2, "max_minutes": 1,
                      "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("monitor-test", root, config, {"model": "mock"})
            one = run.add_branch("first", "read", "text")
            two = run.add_branch("second", "read", "text")
            first = {"tool": "read_file", "args": {"path": "analysis/report.txt", "offset": 0, "limit": 3500}}
            run.branch(one["id"])["history"].append({"action": first, "observation": "A" * 10})
            repeated = {"tool": "read_file", "args": {"path": "analysis/report.txt", "offset": 200, "limit": 3000}}
            self.assertIn("至少 90% 已读过", run._action_issue(two, "", "", repeated))
            new_range = {"tool": "read_file", "args": {"path": "analysis/report.txt", "offset": 3500, "limit": 3000}}
            self.assertEqual(run._action_issue(two, "", "", new_range), "")

    def test_five_second_monitor_updates_state_without_model_call(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = {"title": "fixture", "challenge": "fixture", "target_url": "tcp://127.0.0.1:1",
                      "files": [], "mode": "live", "execution_mode": "disabled", "docker_image": "none",
                      "branch_limit": 1, "max_rounds": 2, "max_minutes": 1,
                      "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("monitor-test", root, config, {"model": "mock"})
            run.update(status="running")
            run.add_branch("first", "observe", "reply")
            with patch.object(engine, "MONITOR_INTERVAL", 0.05):
                worker = threading.Thread(target=run._monitor_loop, daemon=True)
                worker.start()
                time.sleep(0.13)
                run._monitor_stop.set()
                worker.join(timeout=1)
            self.assertGreaterEqual(run.state["monitor"]["checks"], 1)
            self.assertEqual(run.state["monitor"]["active_branches"], ["B01"])
            self.assertEqual(run.state["model_calls"], 0)

    def test_repeated_script_crash_is_not_progress_despite_changing_prompt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = {"title": "fixture", "challenge": "fixture", "target_url": "tcp://127.0.0.1:1",
                      "files": [], "mode": "live", "execution_mode": "docker", "docker_image": "test",
                      "branch_limit": 1, "max_rounds": 2, "max_minutes": 1,
                      "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("crash-test", root, config, {"model": "mock"})
            branch = run.add_branch("first", "observe", "reply")
            (root / "observations").mkdir(exist_ok=True)
            for number in (1, 2):
                raw_name = f"observations/prompt_{number}.bin"
                (root / raw_name).write_bytes(f"random prompt {number}".encode())
                observation = json.dumps({"exit_code": 1, "timed_out": False,
                                          "broker_error": "", "received_bytes": 15,
                                          "responses": [{"raw_path": raw_name}],
                                          "flag_candidates": [],
                                          "script_log_excerpt": "ValueError: same runtime failure"})
                evidence = run.record_evidence(branch["id"],
                                               {"tool": "target_script", "args": {}}, observation)
                self.assertFalse(evidence["progress"])
            self.assertEqual(run.state["monitor"]["repeated_failure"]["count"], 2)
            self.assertTrue(run.state["monitor"]["attention"])

    def test_changing_target_number_with_same_rejection_is_not_new_progress(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = {"title": "fixture", "challenge": "fixture", "target_url": "tcp://127.0.0.1:1",
                      "files": [], "mode": "live", "execution_mode": "docker", "docker_image": "test",
                      "branch_limit": 1, "max_rounds": 2, "max_minutes": 1,
                      "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("structure-test", root, config, {"model": "mock"})
            branch = run.add_branch("first", "send", "reply")
            (root / "observations").mkdir(exist_ok=True)
            results = []
            for number in (8712, 5523):
                raw_name = f"observations/reply_{number}.bin"
                (root / raw_name).write_bytes(
                    f"number {number}\ntry again\n".encode())
                observation = json.dumps({"exit_code": 0, "timed_out": False,
                                          "broker_error": "", "sent_bytes": 1, "received_bytes": 22,
                                          "responses": [{"raw_path": raw_name}],
                                          "flag_candidates": []})
                results.append(run.record_evidence(
                    branch["id"], {"tool": "target_script", "args": {}}, observation))
            self.assertTrue(results[0]["progress"])
            self.assertFalse(results[1]["progress"])
            self.assertFalse(results[1]["salient"])

    def test_parallel_branches_do_not_repeat_inflight_static_read(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "analysis").mkdir()
            (root / "analysis" / "report.txt").write_text("report")
            config = {"title": "fixture", "challenge": "fixture", "target_url": "tcp://127.0.0.1:1",
                      "files": [], "mode": "live", "execution_mode": "disabled", "docker_image": "none",
                      "branch_limit": 2, "max_rounds": 2, "max_minutes": 1,
                      "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("inflight-test", root, config, {"model": "mock"})
            one = run.add_branch("one", "read", "text")
            two = run.add_branch("two", "read", "text")
            entered = threading.Event()
            release = threading.Event()

            class SlowTools:
                calls = 0

                def execute(self, branch_id, action):
                    self.calls += 1
                    entered.set()
                    release.wait(2)
                    return "report"

            tools = SlowTools()
            action = {"tool": "read_file", "args": {"path": "analysis/report.txt"}}
            first_result = []
            worker = threading.Thread(target=lambda: first_result.append(
                run._execute_action(tools, one["id"], None, "read", "text", action)))
            worker.start()
            self.assertTrue(entered.wait(2))
            try:
                second_result = run._execute_action(tools, two["id"], None,
                                                    "read", "text", action)
            finally:
                release.set()
                worker.join(timeout=2)
            self.assertEqual(tools.calls, 1)
            self.assertTrue(second_result["skipped"])
            self.assertEqual(run.state["monitor"]["blocked_duplicates"], 1)
            self.assertEqual(len(first_result), 1)


if __name__ == "__main__":
    unittest.main()
