"""TCP observations include the reply to a first-send action."""

import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from engine import (DEFAULT_FLAG_PATTERN, Run, Toolbox, decisive_evidence,
                    evidence_quote_sources, flag_from_observation)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"Prompt: ")
        line = self.request.recv(128)
        self.server.received = line
        self.request.sendall(b"accepted " + line)


class ClosingHandler(socketserver.BaseRequestHandler):
    def handle(self):
        count = getattr(self.server, "request_count", 0)
        self.server.request_count = count + 1
        if count == 0:
            self.request.sendall(b"Bye")
            return
        self.request.sendall(b"Prompt: ")
        line = self.request.recv(128)
        self.request.sendall(b"accepted " + line)


class LargeReplyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"Prompt: ")
        self.request.recv(128)
        self.request.sendall(b"A" * 10000 + b"\nflag{capture_ok}" + b"B" * 10000)


class DialogueHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        self.request.sendall(b"MENU> ")
        try:
            first = self.request.recv(128)
            self.server.first_received = first
            if first != b"A\n":
                return
            self.request.sendall(b"DATA> ")
            second = self.request.recv(128)
            self.server.second_received = second
            if second == b"B\n":
                self.request.sendall(b"flag{dialogue_ok}\n")
        except (OSError, TimeoutError):
            return


class MultiTurnHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        self.request.sendall(b"BANNER\n")
        received = []
        try:
            for expected, reply in ((b"A\n", b"STEP1\n"),
                                    (b"B\n", b"STEP2\n"),
                                    (b"C\n", b"DONE\n")):
                data = self.request.recv(128)
                received.append(data)
                if data != expected:
                    break
                self.request.sendall(reply)
        except (OSError, TimeoutError):
            pass
        self.server.received = received


class HeaderOnlyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        self.request.sendall(b"READY\n")
        try:
            self.server.first = self.request.recv(128)
            self.request.sendall(b"ERROR\n")
            self.server.second = self.request.recv(128)
        except (OSError, TimeoutError):
            self.server.second = b""


class TcpToolTests(unittest.TestCase):
    def test_dialogue_reuses_branch_connection_across_actions_by_default(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), MultiTurnHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "none", "branch_limit": 1, "max_rounds": 2,
                          "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456797", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                first = json.loads(tools.execute("B01", {"tool": "tcp", "args": {
                    "operation": "send", "data": "A\n"}}))
                self.assertIn("STEP1", first["text"])
                second = json.loads(tools.execute("B01", {"tool": "tcp_dialogue", "args": {
                    "steps": [{"operation": "send", "data": "B\n", "expect": "STEP2"},
                              {"operation": "send", "data": "C\n", "expect": "DONE"}]}}))
                self.assertEqual(second["steps_completed"], 2)
                self.assertIsNone(second["stopped_at"])
                self.assertEqual(server.received, [b"A\n", b"B\n", b"C\n"])
                self.assertEqual(second["responses"][0]["sent_hex_head"], b"B\n".hex())
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_send_expect_does_not_match_initial_banner(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), HeaderOnlyHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "none", "branch_limit": 1, "max_rounds": 2,
                          "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456798", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                observed = json.loads(tools.execute("B01", {"tool": "tcp_dialogue", "args": {
                    "steps": [{"operation": "send", "data": "WRONG\n", "expect": "READY"},
                              {"operation": "send", "data": "SECOND\n"}]}}))
                self.assertEqual(observed["steps_completed"], 1)
                self.assertEqual(observed["stopped_at"], 1)
                self.assertFalse(observed["responses"][0]["expect_matched"])
                self.assertEqual(observed["responses"][0]["expect_checked"], "post_send")
                self.assertEqual(server.first, b"WRONG\n")
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_dialogue_keeps_one_connection_and_stops_on_expected_prompts(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), DialogueHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "python:3.13-slim", "branch_limit": 1,
                          "max_rounds": 2, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456794", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                action = {"tool": "tcp_dialogue", "args": {"steps": [
                    {"operation": "connect", "expect": "MENU>"},
                    {"operation": "send", "data": "A\n", "expect": "DATA>"},
                    {"operation": "send", "data": "B\n", "expect": "flag{"}],
                    "close_after": True}}
                raw = tools.execute("B01", action)
                observed = json.loads(raw)
                self.assertEqual(observed["steps_completed"], 3)
                self.assertIsNone(observed["stopped_at"])
                self.assertEqual(observed["flag_candidates"], ["flag{dialogue_ok}"])
                self.assertEqual(flag_from_observation(raw, DEFAULT_FLAG_PATTERN), "flag{dialogue_ok}")
                self.assertEqual(server.first_received, b"A\n")
                self.assertEqual(server.second_received, b"B\n")
                self.assertTrue(all((run.root / row["raw_path"]).is_file()
                                    for row in observed["responses"]))
                self.assertEqual(evidence_quote_sources(raw, "tcp_dialogue")[-1], "flag{dialogue_ok}\n")
                evidence = run.record_evidence("B01", action, raw)
                self.assertTrue(evidence["salient"])
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_dialogue_expect_mismatch_cancels_later_sends(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), DialogueHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "python:3.13-slim", "branch_limit": 1,
                          "max_rounds": 2, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456795", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                raw = tools.execute("B01", {"tool": "tcp_dialogue", "args": {"steps": [
                    {"operation": "connect", "expect": "NOT_PRESENT"},
                    {"operation": "send", "data": "A\n"}], "close_after": True}})
                observed = json.loads(raw)
                self.assertEqual(observed["steps_completed"], 1)
                self.assertEqual(observed["stopped_at"], 1)
                self.assertIn("后续发送已取消", observed["stop_reason"])
                tools.close()
            server.shutdown()
            worker.join(timeout=3)
            self.assertEqual(getattr(server, "first_received", b""), b"")

    def test_large_tcp_reply_keeps_full_bytes_and_valid_json(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), LargeReplyHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "python:3.13-slim", "branch_limit": 1,
                          "max_rounds": 2, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456792", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                raw = tools.execute("B01", {"tool": "tcp", "args": {
                    "operation": "send", "data": "hello\n"}})
                observed = json.loads(raw)
                self.assertEqual(observed["received_bytes"], len(b"Prompt: ") + 20017)
                self.assertTrue(observed["text_excerpted"])
                self.assertLess(len(raw), 5500)
                self.assertEqual(observed["flag_candidates"], ["flag{capture_ok}"])
                self.assertEqual(flag_from_observation(raw, DEFAULT_FLAG_PATTERN), "flag{capture_ok}")
                self.assertEqual((run.root / observed["raw_path"]).read_bytes(),
                                 b"Prompt: " + b"A" * 10000 + b"\nflag{capture_ok}" + b"B" * 10000)
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_large_python_output_keeps_full_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            config = {"title": "python", "challenge": "offline", "target_url": "",
                      "files": [], "mode": "live", "execution_mode": "local",
                      "docker_image": "python:3.13-slim", "branch_limit": 1,
                      "max_rounds": 2, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
            run = Run("tcp123456793", Path(temp), config, {"model": "mock"})
            tools = Toolbox(run)
            observed = json.loads(tools.execute("B01", {"tool": "run_python",
                                                      "args": {"code": "print('A' * 12000)"}}))
            self.assertEqual(observed["exit_code"], 0)
            self.assertTrue(observed["stdout_excerpted"])
            self.assertLess(len(observed["stdout"]), 3000)
            self.assertEqual((run.root / observed["stdout_path"]).read_bytes().replace(b"\r\n", b"\n"),
                             b"A" * 12000 + b"\n")
            tools.close()

    def test_eof_clears_socket_and_next_send_starts_a_new_connection(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), ClosingHandler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp", "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled", "docker_image": "python:3.13-slim",
                          "branch_limit": 1, "max_rounds": 2, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456790", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                first = json.loads(tools.execute("B01", {"tool": "tcp", "args": {"operation": "connect"}}))
                self.assertEqual(first["text"], "Bye")
                self.assertEqual(first["connection_state"], "closed")
                self.assertNotIn("B01", tools.sockets)
                missing = tools.execute("B01", {"tool": "tcp", "args": {"operation": "read"}})
                self.assertIn("没有活动 TCP 连接", missing)
                reopened = json.loads(tools.execute("B01", {"tool": "tcp", "args": {
                    "operation": "send", "data": "hello\n"}}))
                self.assertEqual(reopened["sent_bytes"], len(b"hello\n"))
                self.assertEqual(reopened["text"], "Prompt: accepted hello\n")
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_first_send_returns_banner_and_reply_and_recv_alias_works(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp", "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled", "docker_image": "python:3.13-slim",
                          "branch_limit": 1, "max_rounds": 2, "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456789", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                first = json.loads(tools.execute("B01", {"tool": "tcp", "args": {
                    "operation": "send", "data": "hello\n"}}))
                self.assertEqual(first["text"], "Prompt: accepted hello\n")
                self.assertEqual(first["initial_bytes"], len(b"Prompt: "))
                self.assertEqual(first["operation"], "send")
                self.assertEqual(first["sent_bytes"], len(b"hello\n"))
                connect_with_data = json.loads(tools.execute("B02", {"tool": "tcp", "args": {
                    "operation": "connect", "data": "world\n"}}))
                self.assertEqual(connect_with_data["text"], "Prompt: accepted world\n")
                self.assertEqual(connect_with_data["sent_bytes"], len(b"world\n"))
                banner = json.loads(tools.execute("B03", {"tool": "tcp", "args": {"operation": "connect"}}))
                self.assertEqual(banner["sent_bytes"], 0)
                self.assertEqual(banner["operation"], "connect")
                self.assertFalse(decisive_evidence(json.dumps(banner), DEFAULT_FLAG_PATTERN))
                second = tools.execute("B01", {"tool": "tcp", "args": {"operation": "recv"}})
                self.assertNotIn("TCP operation", second)
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_generated_file_sends_exact_binary_bytes_and_stays_scoped(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "python:3.13-slim", "branch_limit": 1, "max_rounds": 2,
                          "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456791", Path(temp), config, {"model": "mock"})
                payload = b"A\x00B\n"
                (run.root / "generated" / "payload.bin").write_bytes(payload)
                tools = Toolbox(run)
                sent = json.loads(tools.execute("B01", {"tool": "tcp", "args": {
                    "operation": "send", "data_file": "generated/payload.bin"}}))
                self.assertEqual(sent["sent_bytes"], len(payload))
                self.assertEqual(sent["payload_source"], "generated_file")
                self.assertEqual(sent["text"], "Prompt: accepted A\x00B\n")
                outside = tools.execute("B02", {"tool": "tcp", "args": {
                    "operation": "send", "data_file": "../outside.bin"}})
                self.assertIn("超出当前题目目录", outside)
                (run.root / "generated" / "large.bin").write_bytes(b"A" * 65537)
                large = tools.execute("B02", {"tool": "tcp", "args": {
                    "operation": "send", "data_file": "generated/large.bin"}})
                self.assertIn("1 到 65536", large)
                tools.close()
            server.shutdown()
            worker.join(timeout=3)

    def test_payload_builder_works_without_python_and_sends_exact_bytes(self):
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            with tempfile.TemporaryDirectory() as temp:
                config = {"title": "tcp", "challenge": "tcp",
                          "target_url": f"tcp://127.0.0.1:{server.server_address[1]}",
                          "files": [], "mode": "live", "execution_mode": "disabled",
                          "docker_image": "none", "branch_limit": 1, "max_rounds": 2,
                          "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
                run = Run("tcp123456796", Path(temp), config, {"model": "mock"})
                tools = Toolbox(run)
                action = {"tool": "payload_build", "args": {"parts": [
                    {"text": "A"}, {"repeat": {"hex": "42", "count": 3}},
                    {"pad_to": {"size": 8, "byte_hex": "00"}},
                    {"u32le": "0x12345678"}, {"hex": "0a"}]}}
                built_raw = tools.execute("B01", action)
                built = json.loads(built_raw)
                expected = b"ABBB\0\0\0\0\x78\x56\x34\x12\n"
                self.assertEqual(built["size"], len(expected))
                self.assertEqual((run.root / built["path"]).read_bytes(), expected)
                evidence = run.record_evidence("B01", action, built_raw)
                self.assertFalse(evidence["salient"])
                observed = json.loads(tools.execute("B01", {"tool": "tcp", "args": {
                    "operation": "send", "data_file": built["path"]}}))
                self.assertEqual(observed["sent_bytes"], len(expected))
                self.assertEqual(server.received, expected)
                alias = json.loads(tools.execute("B01", {"tool": "payload_build", "args": {
                    "segments": [{"data": "4142", "encoding": "hex"},
                                 {"data": "C", "encoding": "ascii"}],
                    "output": "../outside.bin"}}))
                self.assertEqual((run.root / alias["path"]).read_bytes(), b"ABC")
                self.assertEqual(alias["normalized_from"], "segments")
                self.assertIn("忽略 output", alias["note"])
                self.assertFalse((run.root.parent / "outside.bin").exists())
                oversized = tools.execute("B01", {"tool": "payload_build", "args": {
                    "parts": [{"repeat": {"hex": "41", "count": 65537}}]}})
                self.assertIn("工具错误", oversized)
                fractional = tools.execute("B01", {"tool": "payload_build", "args": {
                    "parts": [{"pad_to": {"size": 2.5, "byte_hex": "00"}}]}})
                self.assertIn("参数无效", fractional)
                tools.close()
            server.shutdown()
            worker.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
