"""CTFY-0001 v3 container entrypoint for the online agent track.

Reads the mounted task, runs the same engine as the desktop UI, and always
writes the platform result file. Working notes remain under CTFY_WORK_DIR so a
gated follow-up invocation can continue the previous branch tree.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from engine import DEFAULT_FLAG_PATTERN, Run


def _target(value: Any) -> str:
    if isinstance(value, str):
        parsed = urllib.parse.urlsplit(value)
        return value if parsed.scheme in {"http", "https", "tcp"} and parsed.hostname else ""
    if isinstance(value, dict):
        endpoint_type = str(value.get("type") or value.get("protocol") or value.get("scheme") or "").lower()
        raw_url = str(value.get("url") or "")
        if endpoint_type == "tcp" and raw_url and "://" not in raw_url:
            found = _target("tcp://" + raw_url)
            if found:
                return found
        for key in ("url", "entry_url", "endpoint", "address", "target_url"):
            found = _target(value.get(key))
            if found:
                return found
        host = value.get("host")
        port = value.get("port")
        protocol = endpoint_type
        if host and port and protocol in {"tcp", "http", "https"}:
            return f"{protocol}://{host}:{port}/"
        for key in ("services", "target_endpoints", "entry_urls"):
            found = _target(value.get(key))
            if found:
                return found
    if isinstance(value, list):
        for item in value:
            found = _target(item)
            if found:
                return found
    return ""


def _result_path(work: Path, task: dict[str, Any]) -> Path:
    configured = task.get("result") or "result.json"
    if isinstance(configured, dict):
        configured = configured.get("path") or "result.json"
    path = Path(str(configured))
    if not path.is_absolute():
        path = work / path
    if not path.resolve().is_relative_to(work.resolve()):
        raise ValueError("result 路径必须位于 CTFY_WORK_DIR 内")
    return path


def _write_result(path: Path, answers: dict[str, str], status: str, turns: int, tool_calls: int) -> None:
    payload = {"schema_version": 3, "answers": answers, "stop_reason": status,
               "turns": turns, "tool_calls_made": tool_calls}
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        temp_name = stream.name
    os.replace(temp_name, path)


def _task_config(task: dict[str, Any], work: Path, platform_url: str, platform_token: str) -> dict[str, Any]:
    challenge = task.get("challenge") or {}
    if not isinstance(challenge, dict):
        challenge = {}
    questions = task.get("questions") or challenge.get("questions") or []
    if not isinstance(questions, list):
        questions = []
    prompt = "\n".join(f"[{q.get('id', 'flag')}] {q.get('prompt', '')}" for q in questions if isinstance(q, dict))
    title = str(challenge.get("name") or challenge.get("title") or "CTFy 题目")
    description = str(challenge.get("description") or task.get("description") or "")
    target = (_target(task.get("target_endpoints")) or _target(task.get("target_instance"))
              or _target(task.get("entry_urls")) or _target(os.environ.get("CTFY_TARGET_URL")))
    if not target:
        raise ValueError("task.json 没有可识别的在线目标 endpoint")
    files = [str(path.relative_to(work)).replace("\\", "/") for path in (work / "attachments").rglob("*") if path.is_file()]
    raw_turns = task.get("max_turns") or os.environ.get("CTFY_EVAL_MAX_TURNS")
    turns = int(raw_turns) if raw_turns else None
    instance = task.get("target_instance")
    instance_id = str(instance.get("id") if isinstance(instance, dict) else instance or "")
    if platform_url and platform_token and instance_id:
        platform: dict[str, Any] | None = {"url": platform_url.rstrip("/"), "instance_id": instance_id,
                     "challenge_id": str(challenge.get("id") or ""),
                     "question_id": str(questions[0].get("id") if questions and isinstance(questions[0], dict) else "flag"),
                     "question_mode": questions[0].get("mode") if questions and isinstance(questions[0], dict) else None,
                     "competition_id": str(task.get("competition_id") or ""),
                     "answers": {}, "solved_questions": [], "fully_solved": False}
    else:
        platform = None
    return {"title": title, "challenge": description + "\n" + prompt, "target_url": target, "files": files,
            "mode": "live", "execution_mode": "disabled", "docker_image": "python:3.13-slim",
            "orchestration_mode": "autonomous", "branch_limit": 4, "max_parallel_agents": 8,
            "patrol_interval_seconds": 30, "max_rounds": 600, "max_minutes": 30,
            "research_enabled": os.environ.get("CTFY_RESEARCH_ENABLED") == "1",
            "rea_enabled": os.environ.get("CTFY_REA_ENABLED") == "1",
            "feedback_enabled": os.environ.get("CTFY_FEEDBACK_ENABLED", "1") == "1",
            "flag_pattern": DEFAULT_FLAG_PATTERN, "platform": platform,
            "max_model_calls": max(1, turns) if turns is not None else None}


def main() -> int:
    work = Path(os.environ.get("CTFY_WORK_DIR", "/ctfy/work")).resolve()
    task = json.loads((work / "task.json").read_text(encoding="utf-8"))
    if task.get("schema_version") != 3:
        raise ValueError("仅支持 CTFY-0001 task.json schema_version 3")
    output = _result_path(work, task)
    if os.environ.get("CTFY_EVAL_DRY_RUN") == "1":
        _write_result(output, {}, "dry_run", 0, 0)
        return 0
    base = os.environ.get("LLM_BASE_URL", "").strip()
    model = os.environ.get("LLM_MODEL", "").strip()
    key = os.environ.get("LLM_API_KEY", "").strip()
    flavor = os.environ.get("LLM_FLAVOR", "openai").strip().lower()
    if not base or not model:
        raise ValueError("LLM_BASE_URL 与 LLM_MODEL 必须由平台注入")
    if not key:
        raise ValueError("LLM_API_KEY 为空，无法调用比赛模型网关")
    if flavor not in {"openai", "anthropic"}:
        raise ValueError(f"不支持的 LLM_FLAVOR: {flavor}")
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("LLM_BASE_URL 无效")
    platform_url = os.environ.get("CTFY_PLATFORM_URL", "").strip()
    token = os.environ.get("CTFY_TOKEN", "").strip()
    config = _task_config(task, work, platform_url, token)
    secret = {"api_base": base, "api_key": key, "model": model,
              "llm_flavor": flavor, "ctfy_token": token}
    if (work / "state.json").exists():
        run = Run.load("hosted", work, secret)
        run.state["challenge"] = config["challenge"]
        run.state["max_model_calls"] = (run.state.get("model_calls", 0) + config["max_model_calls"]
                                        if config["max_model_calls"] is not None else None)
        if run.state.get("platform"):
            available = [q for q in (task.get("questions") or []) if isinstance(q, dict)]
            solved = set(run.state["platform"].get("answers") or {}) | set(run.state["platform"].get("solved_questions") or [])
            next_question = next((q for q in available if q.get("id") not in solved), None)
            if next_question:
                if run.state["platform"].get("question_id") != str(next_question["id"]):
                    run.state["route_discovery_seeded"] = False
                    run.state["json_credential_probe_seeded"] = False
                run.state["platform"]["question_id"] = str(next_question["id"])
                run.state["platform"]["question_mode"] = next_question.get("mode")
        if run.state.get("status") != "solved":
            run.resume(config["max_rounds"], config["max_minutes"])
            run.thread.join()
    else:
        run = Run("hosted", work, config, secret)
        run.start()
        run.thread.join()
    state = run.snapshot()
    answers: dict[str, str] = {}
    candidate = state.get("candidate_flag")
    if candidate and not candidate.get("verified"):
        question_id = str(candidate.get("question_id") or (config.get("platform") or {}).get("question_id") or
                          next((q.get("id") for q in task.get("questions", []) if isinstance(q, dict)), "flag"))
        solved = set((state.get("platform") or {}).get("solved_questions") or [])
        if question_id not in solved:
            answers[question_id] = str(candidate["value"])
    _write_result(output, answers, state["status"], state["model_calls"], len(state["evidence"]))
    if state["status"] == "error":
        print(state.get("error") or "agent error", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"CTFy agent failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
