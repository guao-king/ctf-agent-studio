"""Bounded, read-only binutils inspection of an uploaded ELF.

The model selects a mode and an attachment. It never supplies a command line.
Local Docker runs use the already selected, network-isolated analysis image;
the CTFy image uses its own binutils installation.
"""

from __future__ import annotations

import functools
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any


TOOLS = ("file", "readelf", "objdump", "strings")
MODES = ("headers", "symbols", "relocations", "strings", "disasm")


@functools.lru_cache(maxsize=16)
def available(execution_mode: str, docker_image: str) -> bool:
    if execution_mode == "docker":
        if not shutil.which("docker"):
            return False
        try:
            check = subprocess.run(
                ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh",
                 docker_image, "-c", "command -v file readelf objdump strings >/dev/null"],
                capture_output=True, timeout=15,
            )
            return check.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False
    return all(shutil.which(tool) for tool in TOOLS)


def _attachment(root: Path, files: list[str], raw: Any) -> Path:
    name = str(raw or "")
    if name not in files:
        raise ValueError("elf_inspect 只能读取当前题目上传的附件")
    path = (root / name).resolve()
    if not path.is_relative_to((root / "attachments").resolve()) or not path.is_file():
        raise ValueError("ELF 附件路径无效")
    with path.open("rb") as stream:
        magic = stream.read(4)
    if path.stat().st_size > 8 * 1024 * 1024 or magic != b"\x7fELF":
        raise ValueError("附件不是 8 MiB 以内的 ELF")
    return path


def _commands(mode: str, file_path: str, args: dict[str, Any]) -> list[list[str]]:
    if mode == "headers":
        return [["file", "-b", "--", file_path],
                ["readelf", "-hW", "--", file_path],
                ["readelf", "-lW", "--", file_path],
                ["readelf", "-dW", "--", file_path]]
    if mode == "symbols":
        return [["readelf", "-Ws", "--", file_path]]
    if mode == "relocations":
        return [["readelf", "-rW", "--", file_path]]
    if mode == "strings":
        return [["strings", "-a", "-t", "x", "-n", "4", "--", file_path]]
    if mode == "disasm":
        if args.get("symbol") is not None:
            symbol = str(args["symbol"])
            if not re.fullmatch(r"[A-Za-z_.$][A-Za-z0-9_.$@]{0,119}", symbol):
                raise ValueError("disasm symbol 无效")
            return [["objdump", "-d", f"--disassemble={symbol}", "--", file_path]]
        try:
            start = int(str(args.get("start", "")), 0)
            length = int(args.get("bytes", 512))
        except (TypeError, ValueError) as exc:
            raise ValueError("disasm 需要 start 地址，bytes 为 1 到 2048") from exc
        if not 0 <= start < 2**64 or not 1 <= length <= 2048 or start + length > 2**64:
            raise ValueError("disasm 地址或长度超出范围")
        return [["objdump", "-d", f"--start-address={start:#x}",
                 f"--stop-address={start + length:#x}", "--", file_path]]
    raise ValueError("elf_inspect mode 必须是 headers/symbols/relocations/strings/disasm")


def inspect(root: Path, files: list[str], args: dict[str, Any],
            execution_mode: str, docker_image: str) -> dict[str, Any]:
    path = _attachment(root, files, args.get("path"))
    mode = str(args.get("mode") or "headers")
    relative = path.relative_to(root.resolve()).as_posix()
    file_path = f"/work/{relative}" if execution_mode == "docker" else str(path)
    commands = _commands(mode, file_path, args)
    chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    codes: list[int] = []
    for command in commands:
        if execution_mode == "docker":
            command = ["docker", "run", "--rm", "--network", "none", "--memory", "768m",
                       "--cpus", "1", "--pids-limit", "64", "--read-only",
                       "-v", f"{root.resolve()}:/work:ro", "-w", "/work",
                       "--entrypoint", command[0], docker_image, *command[1:]]
        try:
            result = subprocess.run(command, capture_output=True, timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("elf_inspect 超时（15 秒）") from exc
        chunks.append(result.stdout)
        stderr_chunks.append(result.stderr)
        codes.append(result.returncode)
        if result.returncode != 0:
            break
    stdout = b"\n".join(chunks)
    stderr = b"\n".join(stderr_chunks)
    limit = 512 * 1024
    return {"path": relative, "mode": mode, "exit_codes": codes,
            "stdout": stdout[:limit], "stderr": stderr[:8192],
            "stdout_bytes": len(stdout), "stderr_bytes": len(stderr),
            "stdout_limited": len(stdout) > limit, "stderr_limited": len(stderr) > 8192}
