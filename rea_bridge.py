"""Read-only REA CLI adapter for an uploaded ELF in the current CTF run.

REA owns binary parsing and Ghidra decompilation. The agent sees a bounded
observation plus a file path for the full report, never an arbitrary command.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import threading
from pathlib import Path
from typing import Any


REA_BIN = os.environ.get("CTF_REA_BIN", "/opt/rea/bin/rea")
REA_PYTHON = os.environ.get("CTF_REA_PYTHON", "/opt/rea/venv/bin/python")
GHIDRA_DIR = os.environ.get("CTF_REA_GHIDRA", "/opt/ghidra")
WSL_DISTRO = os.environ.get("CTF_REA_WSL_DISTRO", "Ubuntu-24.04")
_ANALYSIS_LOCK = threading.Lock()
_READY_LOCK = threading.Lock()
_READY_CONFIRMED = False
_RUNTIME_NAMES = {"_init", "_fini", "_start", "frame_dummy", "register_tm_clones",
                  "deregister_tm_clones", "__do_global_dtors_aux", "_dl_relocate_static_pie"}


def _native_path(path: Path) -> str:
    path = path.resolve()
    if os.name != "nt":
        return str(path)
    drive = path.drive.rstrip(":").lower()
    if not re.fullmatch(r"[a-z]", drive):
        raise ValueError("REA 目前只支持 WSL 可访问的本机盘符")
    return "/mnt/" + drive + "/" + "/".join(path.relative_to(path.anchor).parts)


def _command(*parts: str) -> list[str]:
    command = ["env", f"GHIDRA_INSTALL_DIR={GHIDRA_DIR}",
               f"REA_PWNTOOLS_PYTHON={REA_PYTHON}", REA_BIN, *parts]
    return (["wsl.exe", "-d", WSL_DISTRO, "--", *command] if os.name == "nt" else command)


def ready() -> bool:
    global _READY_CONFIRMED
    if _READY_CONFIRMED:
        return True
    with _READY_LOCK:
        if _READY_CONFIRMED:
            return True
        if os.name != "nt":
            found = (all(Path(p).is_file() for p in (REA_BIN, REA_PYTHON))
                     and Path(GHIDRA_DIR, "support", "analyzeHeadless").is_file())
        else:
            try:
                result = subprocess.run(["wsl.exe", "-d", WSL_DISTRO, "--", "python3", "-c",
                                         "import os,sys; sys.exit(not all(os.access(p,os.X_OK) for p in sys.argv[1:]))",
                                         REA_BIN, REA_PYTHON, f"{GHIDRA_DIR}/support/analyzeHeadless"],
                                        capture_output=True, timeout=30)
                found = result.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                found = False
        # A cold WSL startup can time out. Cache only success so a later run
        # can recover instead of permanently losing REA for this process.
        if found:
            _READY_CONFIRMED = True
        return found


def elf_files(root: Path, names: list[str]) -> list[str]:
    base = (root / "attachments").resolve()
    found = []
    for name in names:
        path = (root / name).resolve()
        if not path.is_relative_to(base) or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            continue
        with path.open("rb") as stream:
            if stream.read(4) == b"\x7fELF":
                found.append(name)
    return found


def has_report(root: Path, name: str) -> bool:
    source = (root / name).resolve()
    if not source.is_file() or not source.is_relative_to((root / "attachments").resolve()):
        return False
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    return (root / "analysis" / f"rea_{digest[:16]}" / "report.txt").is_file()


def _run_rea(*parts: str, timeout: int = 120) -> dict[str, Any]:
    result = subprocess.run(_command(*parts, "--format", "json"), capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"REA 退出码 {result.returncode}: {(result.stderr or result.stdout)[-700:]}")
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"REA 未返回 JSON: {result.stdout[:350]}") from exc
    if not isinstance(value, dict):
        raise RuntimeError("REA 响应不是对象")
    return value


def _functions(folder: Path) -> list[tuple[str, str, str]]:
    entries = []
    for path in (folder / "functions").glob("*.c"):
        raw = path.read_text(encoding="utf-8", errors="replace")
        match = re.search(r"^// name: (.+)$", raw, re.MULTILINE)
        if not match:
            continue
        name = match.group(1)
        if name.startswith("<EXTERNAL>::") or name in _RUNTIME_NAMES:
            continue
        entries.append((name, path.stem, raw))
    entries.sort(key=lambda x: (x[0] != "main", x[0].startswith("FUN_"), x[0], x[1]))
    return entries


def _aarch64_header_layout(source: Path) -> dict[str, Any] | None:
    """Provide honest header-only metadata when REA's layout profile lacks AArch64.

    Ghidra can still analyze the ELF.  This fallback intentionally makes no
    claims about mitigations, sections, or relocations.
    """
    with source.open("rb") as stream:
        header = stream.read(64)
    if len(header) < 20 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] not in (1, 2):
        return None
    order = "little" if header[5] == 1 else "big"
    if int.from_bytes(header[18:20], order) != 183:  # EM_AARCH64
        return None
    elf_type = int.from_bytes(header[16:18], order)
    image_type = {1: "relocatable", 2: "executable", 3: "shared_or_pie", 4: "core"}.get(
        elf_type, f"ELF type {elf_type}")
    return {
        "normalized_result": {"architecture": "AArch64", "image_type": image_type,
                              "mitigations": None},
        "source": "ELF header fallback",
        "limitations": "REA inspect-binary-layout lacks an AArch64 profile; only ELF header fields are shown",
    }


def analyze(root: Path, names: list[str], args: dict[str, Any]) -> str:
    name = str(args.get("path") or "")
    if name not in elf_files(root, names):
        raise ValueError("请选择当前题目附件中的 ELF 文件")
    if not ready():
        raise RuntimeError("REA 运行环境未就绪；请先运行 scripts/setup_rea_wsl.sh")
    mode = str(args.get("mode") or "overview")
    if mode not in {"layout", "overview", "function"}:
        raise ValueError("REA mode 只能是 layout、overview 或 function")
    source = (root / name).resolve()
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    folder = root / "analysis" / f"rea_{digest[:16]}"
    folder.mkdir(parents=True, exist_ok=True)
    layout_file = folder / "layout.json"
    report_file = folder / "report.txt"
    with _ANALYSIS_LOCK:
        if not layout_file.is_file():
            layout = _aarch64_header_layout(source)
            if layout is None:
                layout = _run_rea("inspect-binary-layout", _native_path(source), timeout=45)
            if "normalized_result" not in layout:
                raise RuntimeError(f"REA 布局分析失败: {str(layout)[:500]}")
            layout_file.write_text(json.dumps(layout, ensure_ascii=False), encoding="utf-8")
        else:
            layout = json.loads(layout_file.read_text(encoding="utf-8"))
        data = layout["normalized_result"]
        summary = {"path": name, "sha256": digest, "architecture": data.get("architecture"),
                   "image_type": data.get("image_type"), "mitigations": data.get("mitigations"),
                   "layout_source": layout.get("source", "REA inspect-binary-layout"),
                   "limitations": layout.get("limitations")}
        if mode == "layout":
            return ("ELF layout observations\n" + json.dumps(summary, ensure_ascii=False) + "\n"
                    + "Full layout: " + str(layout_file.relative_to(root)).replace("\\", "/"))
        if not report_file.is_file():
            snapshot = folder / "snapshot.json"
            export = folder / "decompile"
            try:
                _run_rea("analyze", _native_path(source), "--provider", "ghidra",
                         "--snapshot", _native_path(snapshot), timeout=120)
                _run_rea("decompile-all", _native_path(source), "--provider", "ghidra",
                         "--snapshot", _native_path(snapshot), "--output", _native_path(export), timeout=180)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(
                    f"REA/Ghidra 无法分析 {data.get('architecture') or '当前'} ELF: {exc}") from exc
            entries = _functions(export)
            if not entries:
                raise RuntimeError("REA 未导出可查看的函数")
            lines = ["REA ELF/Ghidra observations; pseudocode is not original source.",
                     "Binary SHA-256: " + digest,
                     "Architecture: " + json.dumps(data.get("architecture"), ensure_ascii=False),
                     "Image type: " + str(data.get("image_type")),
                     "Mitigations: " + json.dumps(data.get("mitigations"), ensure_ascii=False),
                     "Layout source: " + str(layout.get("source", "REA inspect-binary-layout")),
                     "Layout limitations: " + str(layout.get("limitations") or "none reported"),
                     "Functions: " + ", ".join(f"{n}@{a}" for n, a, _ in entries), ""]
            for proc, address, raw in entries:
                pseudo = raw.split("// pseudocode: provider-specific; not original source", 1)[-1].strip()
                lines.extend((f"=== {proc} @ {address} ===", pseudo, ""))
            report_file.write_text("\n".join(lines), encoding="utf-8")
        entries = _functions(folder / "decompile")
        relative = str(report_file.relative_to(root)).replace("\\", "/")
        if mode == "function":
            procedure = str(args.get("procedure") or "")
            if not re.fullmatch(r"[\w.$:@<>-]{1,100}", procedure):
                raise ValueError("function 模式需要有效的 procedure 名称或地址")
            match = next(((proc, address, raw) for proc, address, raw in entries
                          if procedure in {proc, address}), None)
            if match is None:
                choices = ", ".join(f"{proc}@{address}" for proc, address, _ in entries[:12])
                raise ValueError(f"函数不存在；请从现有函数中选名称或地址：{choices}；完整列表在 {relative}")
            proc, address, raw = match
            return (f"REA function {proc}@{address}\nFull report: {relative}\n"
                    + raw[:4800] + ("\n…函数输出已截断" if len(raw) > 4800 else ""))
        report = report_file.read_text(encoding="utf-8")
        return (f"REA report: {relative}\n" + report[:5000]
                + ("\n…报告已截断；用 read_file 查看完整报告" if len(report) > 5000 else ""))
