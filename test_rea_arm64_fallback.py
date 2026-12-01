"""AArch64 ELF uses header metadata before Ghidra, without a fake full layout."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import rea_bridge


def fixture(root: Path, machine: int = 183, endian: str = "little") -> tuple[Path, str]:
    name = "attachments/sample.so"
    source = root / name
    source.parent.mkdir(parents=True)
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2  # ELF64
    header[5] = 1 if endian == "little" else 2
    header[16:18] = (3).to_bytes(2, endian)  # ET_DYN
    header[18:20] = machine.to_bytes(2, endian)
    source.write_bytes(header)
    return source, name


class AArch64FallbackTests(unittest.TestCase):
    def test_header_only_layout_skips_unsupported_rea_profile(self) -> None:
        for endian in ("little", "big"):
            with self.subTest(endian=endian), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                _, name = fixture(root, endian=endian)
                with patch.object(rea_bridge, "ready", return_value=True), patch.object(
                        rea_bridge, "_run_rea") as run_rea:
                    result = rea_bridge.analyze(root, [name], {"path": name, "mode": "layout"})
                run_rea.assert_not_called()
                self.assertIn("AArch64", result)
                self.assertIn("ELF header fallback", result)
                self.assertIn("mitigations\": null", result)

    def test_overview_continues_to_ghidra_without_layout_profile(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, name = fixture(root)
            with patch.object(rea_bridge, "ready", return_value=True), patch.object(
                    rea_bridge, "_run_rea", return_value={}) as run_rea, patch.object(
                    rea_bridge, "_functions", return_value=[
                        ("sample", "0x1000", "// name: sample\nreturn 1;")]):
                result = rea_bridge.analyze(root, [name], {"path": name, "mode": "overview"})
            self.assertEqual([call.args[0] for call in run_rea.call_args_list],
                             ["analyze", "decompile-all"])
            self.assertIn("REA report:", result)
            self.assertIn("Architecture: \"AArch64\"", result)
            self.assertIn("Layout source: ELF header fallback", result)

    def test_other_architectures_keep_rea_layout(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, name = fixture(root, machine=62)  # EM_X86_64
            response = {"normalized_result": {"architecture": "x86-64",
                                               "image_type": "shared", "mitigations": {}}}
            with patch.object(rea_bridge, "ready", return_value=True), patch.object(
                    rea_bridge, "_run_rea", return_value=response) as run_rea:
                result = rea_bridge.analyze(root, [name], {"path": name, "mode": "layout"})
            self.assertEqual(run_rea.call_args.args[0], "inspect-binary-layout")
            self.assertIn("x86-64", result)

    def test_ghidra_failure_is_reported_without_layout_claim(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, name = fixture(root)
            with patch.object(rea_bridge, "ready", return_value=True), patch.object(
                    rea_bridge, "_run_rea", side_effect=RuntimeError("unsupported target")):
                with self.assertRaisesRegex(RuntimeError,
                                            "REA/Ghidra 无法分析 AArch64 ELF: unsupported target"):
                    rea_bridge.analyze(root, [name], {"path": name, "mode": "overview"})


if __name__ == "__main__":
    unittest.main()
