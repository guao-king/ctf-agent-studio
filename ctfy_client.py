"""Minimal CTFy v1 client for instance scoped, multi-stage submissions."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class CTFyClient:
    def __init__(self, base_url: str, token: str) -> None:
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("CTFy 平台地址必须是有效的 HTTP(S) URL")
        if not token:
            raise ValueError("CTFy 提交需要访问令牌")
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                data = json.load(response)
        except urllib.error.HTTPError as exc:
            detail = exc.read(500).decode("utf-8", "replace").replace(self.token, "[已隐藏令牌]")
            raise RuntimeError(f"CTFy HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"CTFy 连接失败: {exc.reason}") from exc
        if not isinstance(data, dict):
            raise RuntimeError("CTFy 返回格式异常")
        return data

    def submit(self, instance_id: str, question_id: str, answer: str) -> dict[str, Any]:
        return self._request("POST", "/api/v1/submissions", {
            "instance_id": instance_id, "question_id": question_id, "answer": answer,
        })

    def check(self, instance_id: str, question_id: str, competition_id: str = "") -> dict[str, Any]:
        path = "/api/v1/instances/" + urllib.parse.quote(instance_id, safe="") + "/check"
        if competition_id:
            path += "?" + urllib.parse.urlencode({"competition_id": competition_id})
        return self._request("POST", path, {"question_id": question_id})

    def instance(self, instance_id: str) -> dict[str, Any]:
        return self._request("GET", "/api/v1/instances/" + urllib.parse.quote(instance_id, safe=""))

    def challenge(self, challenge_id: str) -> dict[str, Any]:
        return self._request("GET", "/api/v1/challenges/" + urllib.parse.quote(challenge_id, safe=""))
