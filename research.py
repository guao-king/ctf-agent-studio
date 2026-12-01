"""Small public-web search adapter for the optional CTF research advisor.

Search snippets are untrusted hints. This module never visits result URLs or
sends target credentials to a search provider.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
import urllib.request
from html.parser import HTMLParser


class _Results(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[dict[str, str]] = []
        self.current: dict[str, str] | None = None
        self.field = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a":
            return
        values = dict(attrs)
        classes = (values.get("class") or "").split()
        if "result__a" in classes:
            url = _result_url(values.get("href") or "")
            self.current = {"url": url, "title": "", "snippet": ""} if url else None
            self.field = "title" if self.current else ""
        elif "result__snippet" in classes and self.current:
            self.field = "snippet"

    def handle_endtag(self, tag: str) -> None:
        if tag != "a" or not self.current:
            return
        if self.field == "snippet":
            if self.current["title"]:
                self.rows.append(self.current)
            self.current = None
        self.field = ""

    def handle_data(self, data: str) -> None:
        if self.current and self.field:
            self.current[self.field] += data


def _result_url(href: str) -> str:
    href = html.unescape(href)
    parsed = urllib.parse.urlsplit("https:" + href if href.startswith("//") else href)
    if parsed.hostname and parsed.hostname.endswith("duckduckgo.com"):
        href = urllib.parse.parse_qs(parsed.query).get("uddg", [""])[0]
        parsed = urllib.parse.urlsplit(href)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        return ""
    if parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return ""
    return href[:600]


def safe_query(query: str, target_url: str, title: str = "", *, allow_title: bool = False) -> str:
    """Strip secrets and target hosts; optionally keep the public task title."""
    value = re.sub(r"(?i)(?:flag|ctf|tpctf)\{[^}]*\}", "", query)
    value = re.sub(r"(?i)\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*\S+", "", value)
    value = re.sub(r"https?://\S+|tcp://\S+", "", value)
    if len(title) >= 5 and not allow_title:
        value = re.sub(re.escape(title), "", value, flags=re.IGNORECASE)
    value = re.sub(r"(?i)\b(?:sample|tpctf|challenge)[-_]?\d+\b", "", value)
    host = urllib.parse.urlsplit(target_url).hostname
    if host:
        value = re.sub(re.escape(host), "", value, flags=re.IGNORECASE)
    value = re.sub(r"\b[0-9a-fA-F]{16,}\b", "", value)
    value = re.sub(r"[A-Za-z0-9_-]{32,}", "", value)
    value = " ".join(value.split())[:120]
    return value if len(value) >= 8 else ""


def _github_issue_results(query: str, limit: int) -> list[dict[str, str]]:
    """Use a public structured endpoint when HTML search serves a bot page."""
    terms = [word for word in re.findall(r"[\w+-]+", query)
             if word.casefold() not in {"ctf", "writeup", "writeups", "challenge", "solution"}]
    if not terms:
        return []
    variants = list(dict.fromkeys((" ".join(terms[:4]), " ".join(terms[:2]))))
    for phrase in variants:
        url = "https://api.github.com/search/issues?" + urllib.parse.urlencode({
            "q": f"{phrase} CTF in:title,body", "per_page": min(max(limit, 1), 10)})
        request = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json", "User-Agent": "CTF-Agent-Studio/1.0"})
        with urllib.request.urlopen(request, timeout=12) as response:
            data = json.load(response)
        rows = []
        for item in data.get("items", []):
            if not isinstance(item, dict) or "pull_request" in item:
                continue
            link = _result_url(str(item.get("html_url") or ""))
            title = " ".join(str(item.get("title") or "").split())[:160]
            snippet = " ".join(str(item.get("body") or "").split())[:500]
            if link and title:
                rows.append({"url": link, "title": title, "snippet": snippet})
            if len(rows) >= limit:
                break
        if rows:
            return rows
    return []


def search_writeups(query: str, target_url: str = "", limit: int = 5,
                    title: str = "", *, allow_exact_title: bool = False) -> list[dict[str, str]]:
    """Search public writeup snippets, with no extra package or API key."""
    cleaned = safe_query(query, target_url, title, allow_title=allow_exact_title)
    if not cleaned:
        return []
    try:
        results = _github_issue_results(cleaned, limit)
        if results:
            return results
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        pass
    url = "https://html.duckduckgo.com/html/?" + urllib.parse.urlencode({"q": cleaned})
    request = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
    })
    with urllib.request.urlopen(request, timeout=12) as response:
        raw = response.read(450_000).decode("utf-8", "replace")
    parser = _Results()
    parser.feed(raw)
    seen: set[str] = set()
    results = []
    for row in parser.rows:
        if row["url"] in seen:
            continue
        seen.add(row["url"])
        results.append({"url": row["url"], "title": " ".join(row["title"].split())[:160],
                        "snippet": " ".join(row["snippet"].split())[:500]})
        if len(results) >= limit:
            break
    return results
