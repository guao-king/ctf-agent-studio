"""Local browser UI and JSON API for CTF Agent Studio (Python stdlib only)."""

from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import re
import shutil
import threading
import urllib.parse
import uuid
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ctfy_client import CTFyClient
from engine import DEFAULT_FLAG_PATTERN, Run
import rea_bridge


ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
RUNS = ROOT / "runs"
RUNS.mkdir(exist_ok=True)
MAX_BODY = 36 * 1024 * 1024
MAX_FILES = 20
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_UNPACKED = 24 * 1024 * 1024
ACTIVE: dict[str, Run] = {}
ACTIVE_LOCK = threading.RLock()


def _safe_name(name: str) -> str:
    value = Path(name.replace("\\", "/")).name.strip()
    if not value or value in {".", ".."} or value.startswith("."):
        raise ValueError("附件文件名无效")
    return re.sub(r"[^\w.()\- \u4e00-\u9fff]", "_", value)[:140]


def _save_attachments(run_dir: Path, uploads: list[dict[str, Any]]) -> list[str]:
    if len(uploads) > MAX_FILES:
        raise ValueError(f"最多上传 {MAX_FILES} 个附件")
    folder = run_dir / "attachments"
    folder.mkdir(exist_ok=True)
    names: list[str] = []
    total = 0
    extracted_total = 0
    for item in uploads:
        if not isinstance(item, dict):
            raise ValueError("附件格式不正确")
        name = _safe_name(str(item.get("name", "")))
        try:
            data = base64.b64decode(str(item.get("data", "")), validate=True)
        except Exception as exc:
            raise ValueError(f"附件 {name} 的数据不是合法 Base64") from exc
        if len(data) > MAX_FILE_BYTES:
            raise ValueError(f"附件 {name} 超过 8 MiB")
        total += len(data)
        if total > MAX_UNPACKED:
            raise ValueError("附件总量超过 24 MiB")
        path = folder / name
        if path.exists():
            path = folder / f"{len(names) + 1}_{name}"
        path.write_bytes(data)
        names.append(str(path.relative_to(run_dir)).replace("\\", "/"))
        if zipfile.is_zipfile(path):
            destination = folder / (path.stem + "_extracted")
            destination.mkdir(exist_ok=True)
            with zipfile.ZipFile(path) as archive:
                members = [m for m in archive.infolist() if not m.is_dir()]
                extracted_total += sum(m.file_size for m in members)
                if len(members) > 200 or extracted_total > MAX_UNPACKED:
                    raise ValueError(f"压缩包 {name} 展开后过大")
                for member in members:
                    parts = [part for part in member.filename.replace("\\", "/").split("/") if part]
                    if not parts or any(part in {".", ".."} for part in parts):
                        raise ValueError(f"压缩包 {name} 包含非法路径")
                    target = destination.joinpath(*parts).resolve()
                    if not target.is_relative_to(destination.resolve()):
                        raise ValueError(f"压缩包 {name} 包含越界路径")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(member) as source, target.open("wb") as output:
                        shutil.copyfileobj(source, output, length=1024 * 1024)
                    names.append(str(target.relative_to(run_dir)).replace("\\", "/"))
    return names


def _model_call_limit(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not re.fullmatch(r"[1-9][0-9]{0,3}", str(value)):
        raise ValueError("模型调用上限必须是 1 到 1000 的整数，留空表示不限")
    limit = int(value)
    if limit > 1000:
        raise ValueError("模型调用上限必须是 1 到 1000 的整数，留空表示不限")
    return limit


def _model_output_limit(value: Any) -> int:
    if isinstance(value, bool) or not re.fullmatch(r"[1-9][0-9]{2,4}", str(value)):
        raise ValueError("单次模型输出上限必须是 1024 到 16384 的整数")
    limit = int(value)
    if not 1024 <= limit <= 16384:
        raise ValueError("单次模型输出上限必须是 1024 到 16384 的整数")
    return limit


def _validate(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    mode = str(payload.get("mode", "live"))
    if mode not in {"live", "demo"}:
        raise ValueError("mode 只能是 live 或 demo")
    title = str(payload.get("title", "新题目")).strip()[:120] or "新题目"
    challenge = str(payload.get("challenge", "")).strip()[:40000]
    uploads = payload.get("files") or []
    if not isinstance(uploads, list):
        raise ValueError("files 必须是数组")
    if mode == "live" and not challenge and not uploads:
        raise ValueError("请填写题面或上传附件")
    target_url = str(payload.get("target_url", "")).strip()
    if target_url:
        parsed = urllib.parse.urlsplit(target_url)
        if parsed.scheme not in {"http", "https", "tcp"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("目标地址必须是 http(s):// 或 tcp://，且不可嵌入凭据")
    execution_mode = str(payload.get("execution_mode", "disabled"))
    if execution_mode not in {"disabled", "docker", "local"}:
        raise ValueError("execution_mode 无效")
    if execution_mode == "local" and payload.get("allow_local_execution") is not True:
        raise ValueError("本地 Python 执行需要明确开启")
    docker_image = str(payload.get("docker_image", "python:3.13-slim"))
    if not re.fullmatch(r"[a-zA-Z0-9._:/-]{1,120}", docker_image):
        raise ValueError("Docker 镜像名无效")
    flag_pattern = str(payload.get("flag_pattern") or DEFAULT_FLAG_PATTERN)
    try:
        re.compile(flag_pattern)
    except re.error as exc:
        raise ValueError(f"flag 正则无效: {exc}") from exc
    branch_limit = max(1, min(8, int(payload.get("branch_limit", 4))))
    orchestration_mode = str(payload.get("orchestration_mode", "autonomous"))
    if orchestration_mode not in {"autonomous", "rounds"}:
        raise ValueError("调度模式无效")
    max_rounds = max(1, min(600, int(payload.get("max_rounds", 600))))
    max_minutes = max(1, min(120, int(payload.get("max_minutes", 30))))
    max_model_calls = _model_call_limit(payload.get("max_model_calls"))
    research_enabled = payload.get("research_enabled", False)
    if not isinstance(research_enabled, bool):
        raise ValueError("research_enabled 必须是布尔值")
    rea_enabled = payload.get("rea_enabled", False)
    if not isinstance(rea_enabled, bool):
        raise ValueError("rea_enabled 必须是布尔值")
    feedback_enabled = payload.get("feedback_enabled", True)
    if not isinstance(feedback_enabled, bool):
        raise ValueError("feedback_enabled 必须是布尔值")
    api_base = str(payload.get("api_base", "")).strip()
    api_key = str(payload.get("api_key", "")).strip()
    model = str(payload.get("model", "")).strip()
    reasoning_effort = str(payload.get("reasoning_effort", "")).strip().lower()
    if reasoning_effort not in {"", "low", "high", "max"}:
        raise ValueError("模型思考强度只能是自动、低、高或最高")
    planner_thinking = str(payload.get("planner_thinking", "")).strip().lower()
    if planner_thinking not in {"", "disabled"}:
        raise ValueError("总指挥思考模式只能是自动或关闭")
    model_max_tokens = _model_output_limit(payload.get("model_max_tokens", 4096))
    if mode == "live":
        parsed = urllib.parse.urlsplit(api_base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("请填写合法的模型 API Base URL")
        if not model:
            raise ValueError("请填写模型名称")
    platform = payload.get("platform")
    ctfy_token = str(payload.get("ctfy_token", "")).strip()
    if platform is not None:
        if not isinstance(platform, dict):
            raise ValueError("platform 必须是对象")
        url = str(platform.get("url", "")).rstrip("/")
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("CTFy 平台地址无效")
        instance_id = str(platform.get("instance_id", "")).strip()
        if not instance_id or not ctfy_token:
            raise ValueError("CTFy 自动提交需要实例 ID 和访问令牌")
        question_id = str(platform.get("question_id") or "").strip()
        question_mode = str(platform.get("question_mode") or "").strip().lower()
        instance_info: dict[str, Any] = {}
        if not question_id or not question_mode:
            instance_info = CTFyClient(url, ctfy_token).instance(instance_id)
            questions = [item for item in instance_info.get("questions", []) if isinstance(item, dict)]
            selected = next((item for item in questions if item.get("id") == question_id), None) if question_id else next(
                (item for item in questions if item.get("unlocked", True) and not item.get("answered_correctly")), None)
            if not selected:
                raise ValueError("CTFy 实例没有找到当前可解问题；请检查实例 ID 或填写问题 ID")
            question_id = str(selected["id"])
            question_mode = question_mode or str(selected.get("mode") or "").lower()
        platform = {"url": url, "instance_id": instance_id,
                    "challenge_id": str(platform.get("challenge_id") or instance_info.get("challenge_id") or "").strip(),
                    "question_id": question_id,
                    "question_mode": question_mode or None,
                    "competition_id": str(platform.get("competition_id") or instance_info.get("competition_id") or "").strip(),
                    "answers": {}, "solved_questions": [], "fully_solved": False}
    return (
        {"title": title, "challenge": challenge, "target_url": target_url, "files": [], "mode": mode,
         "execution_mode": execution_mode, "docker_image": docker_image, "branch_limit": branch_limit,
         "orchestration_mode": orchestration_mode, "patrol_interval_seconds": 30,
         "max_parallel_agents": 8,
         "max_rounds": max_rounds, "max_minutes": max_minutes, "max_model_calls": max_model_calls,
         "model_max_tokens": model_max_tokens,
         "flag_pattern": flag_pattern,
         "research_enabled": research_enabled if mode == "live" else False,
         "rea_enabled": rea_enabled if mode == "live" else False,
         "feedback_enabled": feedback_enabled if mode == "live" else False,
         "platform": platform},
        {"api_base": api_base, "api_key": api_key, "model": model,
         "reasoning_effort": reasoning_effort, "planner_thinking": planner_thinking,
         "ctfy_token": ctfy_token},
    )


def _archived_state(run_id: str) -> dict[str, Any] | None:
    path = RUNS / run_id / "state.json"
    if not path.is_file():
        return None
    state = json.loads(path.read_text(encoding="utf-8"))
    if state.get("status") in {"running", "stopping", "queued"}:
        state["status"] = "interrupted"
    return state


class Handler(BaseHTTPRequestHandler):
    server_version = "CTFAgentStudio/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        if not self.path.startswith("/api/runs/"):
            super().log_message(fmt, *args)

    def _json(self, status: int, value: Any) -> None:
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= MAX_BODY:
            raise ValueError("请求体为空或超过 36 MiB")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return value

    def _serve_static(self, path: str) -> None:
        mapping = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js", "/styles.css": "styles.css"}
        filename = mapping.get(path)
        if not filename:
            self._json(404, {"error": "未找到页面"})
            return
        file = WEB / filename
        data = file.read_bytes()
        mime = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        try:
            if path == "/api/health":
                self._json(200, {"ok": True, "version": "0.1.0", "docker_cli": bool(shutil.which("docker")),
                                 "rea_ready": rea_bridge.ready()})
                return
            if path == "/api/runs":
                items = []
                for folder in RUNS.iterdir():
                    if folder.is_dir() and re.fullmatch(r"[a-f0-9]{12}", folder.name):
                        with ACTIVE_LOCK:
                            active = ACTIVE.get(folder.name)
                        state = active.snapshot() if active else _archived_state(folder.name)
                        if state:
                            items.append({k: state.get(k) for k in ("id", "title", "status", "created_at", "updated_at", "round", "candidate_flag")})
                self._json(200, sorted(items, key=lambda x: x["created_at"] or "", reverse=True)[:50])
                return
            match = re.fullmatch(r"/api/runs/([a-f0-9]{12})(?:/(events))?", path)
            if match:
                run_id, resource = match.groups()
                with ACTIVE_LOCK:
                    active = ACTIVE.get(run_id)
                if resource == "events":
                    after = max(0, int(urllib.parse.parse_qs(parsed.query).get("after", ["0"])[0]))
                    if active:
                        self._json(200, active.events_after(after))
                    else:
                        file = RUNS / run_id / "events.jsonl"
                        if not file.exists():
                            self._json(404, {"error": "任务不存在"})
                        else:
                            events = [json.loads(line) for line in file.read_text(encoding="utf-8").splitlines() if line]
                            self._json(200, events[after:])
                    return
                state = active.snapshot() if active else _archived_state(run_id)
                self._json(200 if state else 404, state or {"error": "任务不存在"})
                return
            evidence_match = re.fullmatch(r"/api/runs/([a-f0-9]{12})/evidence/(E[0-9]{4,6})", path)
            if evidence_match:
                run_id, evidence_id = evidence_match.groups()
                with ACTIVE_LOCK:
                    active = ACTIVE.get(run_id)
                state = active.snapshot() if active else _archived_state(run_id)
                entry = next((e for e in (state or {}).get("evidence", []) if e.get("id") == evidence_id), None)
                if not entry:
                    self._json(404, {"error": "证据不存在"})
                else:
                    self._json(200, {"id": evidence_id, "content": (RUNS / run_id / entry["artifact"]).read_text(encoding="utf-8")})
                return
            if path.startswith("/api/"):
                self._json(404, {"error": "未知 API"})
            else:
                self._serve_static(path)
        except Exception as exc:
            self._json(400, {"error": f"{type(exc).__name__}: {exc}"})

    def do_POST(self) -> None:
        try:
            if self.path == "/api/runs":
                payload = self._read_json()
                config, secret = _validate(payload)
                run_id = uuid.uuid4().hex[:12]
                root = RUNS / run_id
                root.mkdir()
                try:
                    config["files"] = _save_attachments(root, payload.get("files") or [])
                except Exception:
                    shutil.rmtree(root)
                    raise
                run = Run(run_id, root, config, secret)
                with ACTIVE_LOCK:
                    ACTIVE[run_id] = run
                run.start()
                self._json(201, {"id": run_id, "status": "running"})
                return
            match = re.fullmatch(r"/api/runs/([a-f0-9]{12})/stop", self.path)
            if match:
                with ACTIVE_LOCK:
                    run = ACTIVE.get(match.group(1))
                if not run:
                    self._json(404, {"error": "任务不存在或已经结束"})
                elif run.state["status"] in {"running", "queued"}:
                    run.stop()
                    self._json(202, {"status": "stopping"})
                else:
                    self._json(200, {"status": run.state["status"]})
                return
            match = re.fullmatch(r"/api/runs/([a-f0-9]{12})/resume", self.path)
            if match:
                payload = self._read_json()
                run_id = match.group(1)
                root = RUNS / run_id
                if not (root / "state.json").is_file():
                    self._json(404, {"error": "任务不存在"})
                    return
                with ACTIVE_LOCK:
                    old = ACTIVE.get(run_id)
                    if old and old.thread and old.thread.is_alive():
                        raise ValueError("任务仍在运行")
                    api_base = str(payload.get("api_base", "")).strip()
                    model = str(payload.get("model", "")).strip()
                    parsed = urllib.parse.urlsplit(api_base)
                    if parsed.scheme not in {"http", "https"} or not parsed.hostname or not model:
                        raise ValueError("续跑时请重新填写模型 API Base URL 和模型名称")
                    reasoning_effort = str(payload.get("reasoning_effort", "")).strip().lower()
                    if reasoning_effort not in {"", "low", "high", "max"}:
                        raise ValueError("模型思考强度只能是自动、低、高或最高")
                    planner_thinking = str(payload.get("planner_thinking", "")).strip().lower()
                    if planner_thinking not in {"", "disabled"}:
                        raise ValueError("总指挥思考模式只能是自动或关闭")
                    secret = {"api_base": api_base, "api_key": str(payload.get("api_key", "")).strip(),
                              "model": model, "reasoning_effort": reasoning_effort,
                              "planner_thinking": planner_thinking,
                              "ctfy_token": str(payload.get("ctfy_token", "")).strip()}
                    run = Run.load(run_id, root, secret)
                    run.state["model_max_tokens"] = _model_output_limit(
                        payload.get("model_max_tokens", run.state.get("model_max_tokens", 4096)))
                    if run.state.get("platform") and not secret["ctfy_token"]:
                        raise ValueError("CTFy 任务续跑需要重新填写平台访问令牌")
                    research_enabled = payload.get("research_enabled", run.state.get("research_enabled", False))
                    if not isinstance(research_enabled, bool):
                        raise ValueError("research_enabled 必须是布尔值")
                    run.state["research_enabled"] = research_enabled
                    rea_enabled = payload.get("rea_enabled", run.state.get("rea_enabled", False))
                    if not isinstance(rea_enabled, bool):
                        raise ValueError("rea_enabled 必须是布尔值")
                    run.state["rea_enabled"] = rea_enabled
                    feedback_enabled = payload.get("feedback_enabled", run.state.get("feedback_enabled", True))
                    if not isinstance(feedback_enabled, bool):
                        raise ValueError("feedback_enabled 必须是布尔值")
                    run.state["feedback_enabled"] = feedback_enabled
                    if "max_model_calls" in payload:
                        limit = _model_call_limit(payload["max_model_calls"])
                        if limit is not None and limit <= run.state.get("model_calls", 0):
                            raise ValueError("模型调用上限必须高于当前已用次数；留空可取消上限")
                        run.state["max_model_calls"] = limit
                    run.resume(int(payload.get("extra_rounds", 6)), int(payload.get("extra_minutes", 15)))
                    ACTIVE[run_id] = run
                self._json(202, {"id": run_id, "status": "running", "max_rounds": run.state["max_rounds"]})
                return
            self._json(404, {"error": "未知 API"})
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:
            self._json(500, {"error": f"{type(exc).__name__}: {exc}"})


def main() -> None:
    parser = argparse.ArgumentParser(description="CTF Agent Studio local UI")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"CTF Agent Studio: {url}", flush=True)
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
