"""A slow WSL startup must not remove REA from later Agent runs."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import rea_bridge


class REAReadinessTests(unittest.TestCase):
    def test_successful_readiness_is_cached(self) -> None:
        with patch.object(rea_bridge, "_READY_CONFIRMED", False), patch.object(
                rea_bridge.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.assertTrue(rea_bridge.ready())
            self.assertTrue(rea_bridge.ready())
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_cold_start_timeout_is_not_cached(self) -> None:
        with patch.object(rea_bridge, "_READY_CONFIRMED", False), patch.object(
                rea_bridge.subprocess, "run", side_effect=[
                    subprocess.TimeoutExpired("wsl.exe", 30), SimpleNamespace(returncode=0)]) as run:
            self.assertFalse(rea_bridge.ready())
            self.assertTrue(rea_bridge.ready())
            self.assertEqual(run.call_count, 2)

    def test_missing_function_names_actual_choices(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "attachments" / "chall"
            source.parent.mkdir()
            source.write_bytes(b"\x7fELFexample")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()[:16]
            folder = root / "analysis" / f"rea_{digest}"
            functions = folder / "decompile" / "functions"
            functions.mkdir(parents=True)
            (folder / "layout.json").write_text(json.dumps({"normalized_result": {
                "architecture": "x86", "image_type": "executable", "mitigations": {}
            }}), encoding="utf-8")
            (folder / "report.txt").write_text("cached", encoding="utf-8")
            (functions / "0x401000.c").write_text("// name: main\nreturn 0;", encoding="utf-8")
            with patch.object(rea_bridge, "ready", return_value=True):
                with self.assertRaisesRegex(ValueError, "main@0x401000"):
                    rea_bridge.analyze(root, ["attachments/chall"], {"path": "attachments/chall",
                                                                 "mode": "function", "procedure": "imagined_name"})


if __name__ == "__main__":
    unittest.main()
