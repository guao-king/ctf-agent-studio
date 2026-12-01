"""Read-only ELF inspection is scoped to uploaded attachments and bounded output."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import elf_inspect
from engine import DEFAULT_FLAG_PATTERN, Run, Toolbox


class ElfInspectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "attachments").mkdir()
        (self.root / "attachments" / "sample.elf").write_bytes(b"\x7fELF" + b"\0" * 64)
        self.name = "attachments/sample.elf"

    def tearDown(self):
        self.temp.cleanup()

    def test_rejects_unlisted_path_and_non_elf(self):
        outside = self.root / "secret"
        outside.write_bytes(b"\x7fELF")
        with self.assertRaisesRegex(ValueError, "上传"):
            elf_inspect.inspect(self.root, [self.name],
                                {"path": "secret", "mode": "headers"}, "disabled", "")
        (self.root / "attachments" / "text").write_text("hello")
        with self.assertRaisesRegex(ValueError, "不是"):
            elf_inspect.inspect(self.root, ["attachments/text"],
                                {"path": "attachments/text", "mode": "headers"}, "disabled", "")

    def test_disassembly_address_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "长度超出"):
            elf_inspect.inspect(self.root, [self.name],
                                {"path": self.name, "mode": "disasm", "start": "0x1000",
                                 "bytes": 1000000}, "disabled", "")
        with self.assertRaisesRegex(ValueError, "symbol 无效"):
            elf_inspect.inspect(self.root, [self.name],
                                {"path": self.name, "mode": "disasm", "symbol": ";rm -rf /"},
                                "disabled", "")

    def test_docker_invocation_is_read_only_and_networkless(self):
        seen = []

        def fake_run(command, **kwargs):
            seen.append(command)
            return subprocess.CompletedProcess(command, 0, b"ELF info", b"")

        with patch.object(elf_inspect.subprocess, "run", side_effect=fake_run):
            result = elf_inspect.inspect(self.root, [self.name],
                                         {"path": self.name, "mode": "headers"},
                                         "docker", "test-image")
        self.assertEqual(result["exit_codes"], [0, 0, 0, 0])
        self.assertEqual(len(seen), 4)
        for command in seen:
            self.assertIn("--network", command)
            self.assertEqual(command[command.index("--network") + 1], "none")
            self.assertIn("--read-only", command)
            self.assertIn(f"{self.root.resolve()}:/work:ro", command)
            self.assertEqual(command[command.index("--entrypoint") + 1] in elf_inspect.TOOLS, True)
            self.assertNotIn("sh", command)

    def test_toolbox_keeps_full_output_and_returns_valid_json(self):
        config = {"title": "ELF test", "challenge": "inspect", "target_url": "tcp://127.0.0.1:9",
                  "files": [self.name], "mode": "live", "execution_mode": "disabled",
                  "docker_image": "none", "branch_limit": 1, "max_rounds": 1,
                  "max_minutes": 1, "flag_pattern": DEFAULT_FLAG_PATTERN}
        run = Run("elf123456789", self.root, config, {"model": "mock"})
        long_output = b"A" * 12000
        with patch.object(elf_inspect, "available", return_value=True), patch.object(
                elf_inspect, "inspect", return_value={"path": self.name, "mode": "strings",
                                                   "exit_codes": [0], "stdout": long_output,
                                                   "stderr": b"", "stdout_bytes": len(long_output),
                                                   "stderr_bytes": 0, "stdout_limited": False,
                                                   "stderr_limited": False}):
            result = json.loads(Toolbox(run).execute("B01", {"tool": "elf_inspect",
                                                            "args": {"path": self.name, "mode": "strings"}}))
        self.assertEqual((self.root / result["stdout_path"]).read_bytes(), long_output)
        self.assertIn("中间内容已省略", result["stdout"])
        self.assertEqual(result["stdout_bytes"], 12000)


if __name__ == "__main__":
    unittest.main()
