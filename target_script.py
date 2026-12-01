"""Run one model-authored Python experiment against one TCP target.

The Python process has no network.  A small stdio broker owns the only target
socket, so a script can read, calculate and send without losing its session.
Only bytes received by the broker from the target count as answer evidence.
"""

from __future__ import annotations

import base64
import hashlib
import json
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any


MAX_CODE = 16000
MAX_TRANSFER = 2 * 1024 * 1024
MAX_CAPTURE = 256 * 1024

# stdout is reserved for RPC; ordinary script print() goes to stderr.
RUNTIME = r'''
import base64, contextlib, json, sys

# Large-base CTF tasks routinely serialize integers far beyond Python's
# default 4300-digit safety limit; the container still has CPU/memory/time caps.
if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(100000)

_protocol_out = sys.stdout
_protocol_in = sys.stdin

def _rpc(operation, **arguments):
    _protocol_out.write(json.dumps({"op": operation, **arguments}, separators=(",", ":")) + "\n")
    _protocol_out.flush()
    line = _protocol_in.readline()
    if not line:
        raise RuntimeError("target broker closed")
    reply = json.loads(line)
    if not reply.get("ok"):
        if reply.get("error_type") == "timeout":
            raise TimeoutError(reply.get("error", "target timed out"))
        raise RuntimeError(reply.get("error", "target broker error"))
    return reply

class TargetSession:
    def __init__(self):
        self.connected = False
        self._buffer = b""

    def connect(self):
        _rpc("connect")
        self.connected = True
        self._buffer = b""
        return self

    def _ensure(self):
        if not self.connected:
            self.connect()

    def recv(self, size=4096, timeout=3):
        self._ensure()
        size = max(1, min(int(size), 65536))
        if self._buffer:
            result, self._buffer = self._buffer[:size], self._buffer[size:]
            return result
        reply = _rpc("recv", size=size, timeout=float(timeout))
        return base64.b64decode(reply["data"])

    def recvuntil(self, marker, timeout=3):
        marker = marker.encode() if isinstance(marker, str) else bytes(marker)
        if not marker:
            raise ValueError("empty marker")
        import time
        deadline = time.monotonic() + float(timeout)
        result = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("marker not received")
            try:
                part = self.recv(4096, min(remaining, 3))
            except TimeoutError:
                continue
            if not part:
                return bytes(result)
            result.extend(part)
            at = result.find(marker)
            if at >= 0:
                end = at + len(marker)
                self._buffer = bytes(result[end:]) + self._buffer
                return bytes(result[:end])

    def recvline(self, timeout=3):
        return self.recvuntil(b"\n", timeout)

    def send(self, data):
        self._ensure()
        if isinstance(data, str):
            data = data.encode()
        data = bytes(data)
        _rpc("send", data=base64.b64encode(data).decode("ascii"))
        return len(data)

    def sendline(self, data=b""):
        if isinstance(data, str):
            data = data.encode()
        return self.send(bytes(data) + b"\n")

    def sendafter(self, marker, data, timeout=3):
        self.recvuntil(marker, timeout)
        return self.send(data)

    def sendlineafter(self, marker, data, timeout=3):
        self.recvuntil(marker, timeout)
        return self.sendline(data)

    def close(self):
        _rpc("close")
        self.connected = False
        self._buffer = b""

session = TargetSession()
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as source:
    code = source.read()
with contextlib.redirect_stdout(sys.stderr):
    exec(compile(code, path, "exec"), {"__name__": "__main__", "session": session})
'''


def _collect_stream(stream: Any, output: bytearray, limit: int) -> None:
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if len(output) < limit:
                output.extend(chunk[:limit - len(output)])
    finally:
        stream.close()


def _run_broker(command: list[str], target_url: str, root: Path, flag_pattern: str,
                timeout: float, container_name: str | None = None) -> dict[str, Any]:
    target = urllib.parse.urlsplit(target_url)
    if target.scheme != "tcp" or not target.hostname or not target.port:
        raise ValueError("target_script 只支持当前 tcp:// 题目")
    process = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert process.stdin and process.stdout and process.stderr
    incoming: queue.Queue[bytes | None] = queue.Queue()
    logs = bytearray()

    def read_protocol() -> None:
        try:
            while True:
                line = process.stdout.readline(MAX_TRANSFER * 2 + 4096)
                if not line:
                    break
                incoming.put(line)
        finally:
            incoming.put(None)

    reader = threading.Thread(target=read_protocol, daemon=True)
    log_reader = threading.Thread(target=_collect_stream, args=(process.stderr, logs, 65536), daemon=True)
    reader.start()
    log_reader.start()
    deadline = time.monotonic() + timeout
    sock: socket.socket | None = None
    captures: list[bytearray] = []
    sent_bytes = 0
    received_bytes = 0
    operations = 0
    timed_out = False
    broker_error = ""
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                line = incoming.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                if process.poll() is not None and not reader.is_alive():
                    break
                continue
            if line is None:
                break
            operations += 1
            try:
                if len(line) > MAX_TRANSFER * 2 + 4000:
                    raise ValueError("script RPC message too large")
                request = json.loads(line)
                operation = request.get("op")
                if operation == "connect":
                    if len(captures) >= 32:
                        raise ValueError("too many target connections")
                    if sock:
                        sock.close()
                    sock = socket.create_connection((target.hostname, target.port), timeout=5)
                    sock.settimeout(3)
                    captures.append(bytearray())
                    reply = {"ok": True}
                elif operation == "close":
                    if sock:
                        sock.close()
                    sock = None
                    reply = {"ok": True}
                elif operation == "send":
                    if sock is None:
                        raise ValueError("target connection is closed")
                    data = base64.b64decode(request.get("data", ""), validate=True)
                    if not data or sent_bytes + len(data) > MAX_TRANSFER:
                        raise ValueError("target send limit exceeded")
                    sock.sendall(data)
                    sent_bytes += len(data)
                    reply = {"ok": True}
                elif operation == "recv":
                    if sock is None:
                        raise ValueError("target connection is closed")
                    size = max(1, min(65536, int(request.get("size", 4096))))
                    wait = max(0.05, min(8.0, float(request.get("timeout", 3))))
                    sock.settimeout(min(wait, max(0.05, deadline - time.monotonic())))
                    data = sock.recv(min(size, MAX_CAPTURE - received_bytes))
                    received_bytes += len(data)
                    captures[-1].extend(data)
                    reply = {"ok": True, "data": base64.b64encode(data).decode("ascii")}
                    if received_bytes >= MAX_CAPTURE:
                        broker_error = "target capture limit reached"
                        break
                else:
                    raise ValueError("unknown target broker operation")
            except socket.timeout as exc:
                reply = {"ok": False, "error_type": "timeout", "error": str(exc) or "target timed out"}
            except Exception as exc:
                reply = {"ok": False, "error_type": "error", "error": f"{type(exc).__name__}: {exc}"}
            try:
                process.stdin.write((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
                process.stdin.flush()
            except (BrokenPipeError, OSError):
                break
    finally:
        if sock:
            sock.close()
        if process.poll() is None:
            try:
                process.wait(timeout=0.3 if not timed_out else 0.05)
            except subprocess.TimeoutExpired:
                try:
                    process.terminate()
                    process.wait(timeout=2)
                except (subprocess.TimeoutExpired, OSError):
                    process.kill()
        if container_name:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=8)
        reader.join(timeout=2)
        log_reader.join(timeout=2)
        process.stdin.close()
        process.stdout.close()
    relative_log = Path("observations") / f"target_script_{uuid.uuid4().hex}.log"
    log_path = root / relative_log
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # Script output cannot certify a flag. Redact candidate-shaped strings before
    # it enters an observation that the generic answer extractor can read.
    log_text = logs.decode("utf-8", "replace")
    log_text = re.sub(flag_pattern, "[script output redacted]", log_text)
    log_path.write_text(log_text, encoding="utf-8")
    response_rows = []
    candidates = []
    pattern = re.compile(flag_pattern)
    for index, capture in enumerate(captures, start=1):
        raw = bytes(capture)
        relative = Path("observations") / f"target_script_{uuid.uuid4().hex}_c{index}.bin"
        (root / relative).write_bytes(raw)
        decoded = raw.decode("utf-8", "replace")
        response_rows.append({"connection": index, "received_bytes": len(raw),
                              "raw_path": relative.as_posix(),
                              "text": decoded[:1500] + ("\n…完整回复见 raw_path" if len(decoded) > 1500 else ""),
                              "sha256": hashlib.sha256(raw).hexdigest()})
        candidates.extend(match.group(0) for match in pattern.finditer(decoded))
    return {"exit_code": process.returncode, "timed_out": timed_out,
            "broker_error": broker_error, "operations": operations,
            "connections": len(captures), "sent_bytes": sent_bytes,
            "received_bytes": received_bytes, "responses": response_rows,
            "flag_candidates": list(dict.fromkeys(candidates))[:3],
            "script_log_path": relative_log.as_posix(),
            "script_log_excerpt": log_text[-1200:]}


def run(root: Path, target_url: str, image: str, code: str,
        flag_pattern: str, timeout: float = 60) -> str:
    if not code or len(code) > MAX_CODE:
        raise ValueError(f"target_script code 必须是 1 到 {MAX_CODE} 字符")
    if not 5 <= timeout <= 90:
        raise ValueError("target_script timeout 必须在 5 到 90 秒之间")
    relative = Path("generated") / f"target_script_{uuid.uuid4().hex}.py"
    script_path = root / relative
    script_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.write_text(code, encoding="utf-8")
    container_name = f"ctf-target-script-{uuid.uuid4().hex[:12]}"
    command = ["docker", "run", "--rm", "-i", "--name", container_name,
               "--network", "none", "--memory", "768m", "--cpus", "1",
               "--pids-limit", "64", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "-v", f"{root.resolve()}:/work:ro",
               "-v", f"{(root / 'generated').resolve()}:/work/generated:rw",
               "-w", "/work", image,
               "python", "-u", "-c", RUNTIME, f"/work/{relative.as_posix()}"]
    result = _run_broker(command, target_url, root, flag_pattern, timeout, container_name)
    result["script_path"] = relative.as_posix()
    result["network"] = "target broker only; container network disabled"
    return json.dumps(result, ensure_ascii=False)


def run_for_test(root: Path, target_url: str, code: str,
                 flag_pattern: str, timeout: float = 10) -> dict[str, Any]:
    """Exercise the same broker with trusted fixture code, without Docker startup."""
    relative = Path("generated") / f"target_script_test_{uuid.uuid4().hex}.py"
    script_path = root / relative
    script_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.write_text(code, encoding="utf-8")
    return _run_broker([sys.executable, "-u", "-c", RUNTIME, str(script_path)],
                       target_url, root, flag_pattern, timeout)
