"""Asynchronous worker and commander orchestration for live CTF runs.

Workers keep their own hypotheses and history. The commander sees a compact
board every patrol or when a worker reports a milestone. Tool outputs remain
the source of evidence; neither HTTP status nor novelty is a milestone.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any


def _short(value: Any, limit: int = 240) -> str:
    text = str(value or "")
    return text[:limit]


def _evidence(run: Any, evidence_id: str, branch_id: str) -> tuple[dict[str, Any] | None, str]:
    with run.lock:
        item = next((row for row in run.state["evidence"]
                     if row["id"] == evidence_id and row["branch"] == branch_id), None)
    if not item:
        return None, ""
    try:
        return item, (run.root / item["artifact"]).read_text(encoding="utf-8")
    except OSError:
        return item, ""


def _quote_in_output(item: dict[str, Any] | None, raw: str, quote: str) -> bool:
    if not item or len(quote.strip()) < 8 or raw.startswith("工具错误:"):
        return False
    from engine import evidence_quote_sources

    needle = " ".join(quote.split())
    return any(quote in source or needle in " ".join(source.split())
               for source in evidence_quote_sources(raw, str(item.get("tool") or "")))


def report_milestone(run: Any, branch_id: str, claim: Any) -> None:
    if not isinstance(claim, dict) or claim.get("kind") not in {"breakthrough", "blocked"}:
        return
    evidence_id = str(claim.get("evidence_id") or "")
    quote = str(claim.get("quote") or "").strip()
    item, raw = _evidence(run, evidence_id, branch_id)
    # This is a provenance check, not an automatic judgement of progress.
    grounded = _quote_in_output(item, raw, quote)
    report = {"id": "", "time": run.state["updated_at"], "branch_id": branch_id,
              "kind": claim["kind"], "claim": _short(claim.get("claim"), 480),
              "evidence_id": evidence_id, "quote": _short(quote, 400),
              "grounded": grounded, "verified_how": _short(claim.get("verified_how"), 360),
              "limits": _short(claim.get("limits"), 360),
              "next_blocker": _short(claim.get("next_blocker"), 300),
              "requested_help": _short(claim.get("requested_help"), 300)}
    with run.lock:
        reports = run.state.setdefault("milestone_reports", [])
        if any(row["branch_id"] == branch_id and row["kind"] == report["kind"]
               and row["evidence_id"] == evidence_id and row["claim"] == report["claim"]
               for row in reports):
            return
        report["id"] = f"M{len(reports) + 1:04d}"
        reports.append(report)
        branch = run.branch(branch_id)
        branch["latest_report"] = report["id"]
        if grounded:
            branch["progress"] = ("突破待总指挥核验：" if claim["kind"] == "breakthrough"
                                  else "子 Agent 报告卡点：") + _short(claim.get("claim"), 100)
        run._save()
    run.emit("milestone", ("子 Agent 上报突破" if claim["kind"] == "breakthrough"
                           else "子 Agent 上报卡点") + ("；证据原文已核对" if grounded
                                                       else "；证据引用待核对"),
             branch_id, report)
    run._autonomous_wake.set()


def _board(run: Any) -> dict[str, Any]:
    with run.lock:
        branches = []
        for branch in run.state["branches"]:
            if branch.get("kind") == "preflight":
                continue
            recent = branch.get("history", [])[-3:]
            recent_window = branch.get("history", [])[-12:]
            signatures: dict[str, int] = {}
            for step in recent_window:
                signature = json.dumps(step.get("action") or {}, ensure_ascii=False, sort_keys=True)
                signatures[signature] = signatures.get(signature, 0) + 1
            branches.append({"id": branch["id"], "parent": branch.get("parent"),
                             "title": branch["title"], "hypothesis": branch["hypothesis"],
                             "status": branch["status"], "steps": branch["steps"],
                             "progress": branch.get("progress"),
                             "working_notes": branch.get("working_notes", {}),
                             "last_actions": [{"tool": (step.get("action") or {}).get("tool"),
                                               "args": _short(json.dumps((step.get("action") or {}).get("args") or {},
                                                                         ensure_ascii=False), 180),
                                               "evidence_id": step.get("evidence_id"),
                                               "observation": _short(step.get("observation"), 260)}
                                              for step in recent],
                             "repeated_actions": [{"action": _short(signature, 220), "count": count}
                                                  for signature, count in signatures.items() if count >= 2][:5],
                             "recent_tool_errors": sum(str(step.get("observation") or "").startswith("工具错误:")
                                                       for step in recent_window),
                             "recent_noop_actions": sum((step.get("action") or {}).get("tool") == "none"
                                                        for step in recent_window),
                             "current_work": run._monitor_work.get(branch["id"], {}).get("phase"),
                             "latest_report": branch.get("latest_report")})
        reports = run.state.get("milestone_reports", [])
        pending = [row for row in reports if row["id"] not in run._autonomous_seen_reports]
        advisor = run.state.get("advisor") or {}
        return {"task": {"title": run.state["title"], "challenge": run.state["challenge"],
                         "target_url": run.state["target_url"], "files": run.state["files"]},
                "branches": branches[-24:], "pending_reports": pending[-8:],
                "accepted_facts": run.state.get("accepted_facts", [])[-12:],
                "recent_rejections": [{"branch_id": event.get("branch"),
                                       "reason": _short(event.get("message"), 180)}
                                      for event in run.events[-80:]
                                      if event.get("kind") == "commander_order_rejected"][-5:],
                "advisor": {"status": advisor.get("status"), "summary": advisor.get("summary"),
                            "suggestions": advisor.get("suggestions", []),
                            "sources": advisor.get("results", [])[:8]},
                "recent_orders": run.state.get("commander_decisions", [])[-3:],
                "objective": {"candidate_flag": bool(run.state.get("candidate_flag")),
                              "platform_solved": bool((run.state.get("platform") or {}).get("fully_solved"))},
                "remaining_minutes": max(0, round((run._autonomous_deadline - time.monotonic()) / 60, 1))}


def _verified_fact(run: Any, proposal: Any) -> dict[str, str] | None:
    if not isinstance(proposal, dict):
        return None
    branch_id = str(proposal.get("branch_id") or "")
    evidence_id = str(proposal.get("evidence_id") or "")
    quote = str(proposal.get("quote") or "").strip()
    item, raw = _evidence(run, evidence_id, branch_id)
    if not _quote_in_output(item, raw, quote):
        return None
    return {"branch_id": branch_id, "evidence_id": evidence_id,
            "quote": _short(quote, 400), "meaning": _short(proposal.get("meaning"), 300),
            "limits": _short(proposal.get("limits"), 240)}


def _commander_review(run: Any, model: Any, trigger: str) -> None:
    board = _board(run)
    run.emit("commander_patrol", f"总指挥检查最新进度：{trigger}",
             detail={"reports": [row["id"] for row in board["pending_reports"]]})
    if run._remaining_model_calls() == 0:
        return
    answer = model.ask(
        "你是 CTF 总指挥。只查看这份最新进度表；如需更多原始证据，可先让相关子 Agent 核验。"
        "子 Agent 的突破报告是主张，不是事实；核对报告中的原文、适用范围及反例。"
        "HTTP 200、服务有回包、输出变化、离线载荷生成都不自动算取得突破。"
        "进度表中的 repeated_actions、recent_tool_errors 是客观活动统计；若分支反复做同一动作，"
        "优先让它换一项可区分的实验，勿把重复回包当作新进展。"
        "一个方向先出进展，不能仅凭速度停掉其他方向；独立评估每个方向是否还值得跑。"
        "进度表中的 recent_rejections 是上次因证据不足而被拒绝的暂停命令；不要原样重提。"
        "已经暂停的分支无需再次下暂停命令。"
        "允许静观其变，不必每次下命令。巡查不打断正在执行的工具。"
        "如果简报不足以判断，可填 inspect_evidence_ids:['E编号'] 请求最多两份原始证据；看完再下最终指令。"
        "返回 JSON：{decision:'observe'|'direct',summary:'公开简述',parallelism:当前建议同时运行的子Agent数1至8,"
        "inspect_evidence_ids:[],"
        "accepted_facts:[{branch_id,evidence_id,quote,meaning,limits}],"
        "orders:[{branch_id,operation:'continue'|'pause'|'resume'|'redirect',reason,assignment,"
        "basis:'own_disproof'|'verified_redundancy',basis_evidence_id,basis_quote,shared_fact_id,fact_ids:[]}],"
        "暂停须引用被暂停分支自己的工具证据：自身假设已被反证，或另一分支已核对完成同一难点。"
        "仅因为别的分支更快、自己暂未发现结果、或猜测可能重复，不能暂停。"
        "redirect 只用于原假设内的下一步核验；改变假设要建立新分支。"
        "new_branches:[{parent_id,title,source_quote,hypothesis,expected,first_action:{tool,args},"
        "fact_ids:['E0001']}]}。新增分支要与已有方向有实质区别；只把已核对的事实交接给新分支。"
        "军师资料只能提出待测思路，不能当作本题证据。只输出 JSON，不输出私有思维链。",
        board, "总指挥")
    if not isinstance(answer, dict):
        answer = {}
    requested = answer.get("inspect_evidence_ids")
    requested = requested[:2] if isinstance(requested, list) else []
    inspected = []
    for evidence_id in dict.fromkeys(str(value) for value in requested if isinstance(value, str)):
        with run.lock:
            item = next((row for row in run.state["evidence"] if row["id"] == evidence_id), None)
        if not item:
            continue
        item, raw = _evidence(run, evidence_id, item["branch"])
        if not item or not raw:
            continue
        from engine import evidence_quote_sources, excerpt

        visible = "\n".join(evidence_quote_sources(raw, str(item.get("tool") or "")))
        inspected.append({"evidence_id": evidence_id, "branch_id": item["branch"],
                          "tool": item.get("tool"), "artifact": item.get("artifact"),
                          "raw_excerpt": excerpt(visible, 2300, 700)})
    if inspected and run._remaining_model_calls() != 0:
        run.emit("commander_inspect", "总指挥按需查阅原始证据",
                 detail={"evidence_ids": [row["evidence_id"] for row in inspected]})
        followup = model.ask(
            "你是同一个 CTF 总指挥。这是你刚请求的原始工具输出；请基于它们和进度表做最终决定。"
            "证据来自何分支已标明。不要自动相信子 Agent 的突破主张；只输出与上一问相同的 JSON 字段，"
            "但本次不要再请求 inspect_evidence_ids。普通回包不等于突破。",
            {"board": board, "initial_assessment": answer, "inspected": inspected}, "总指挥")
        if isinstance(followup, dict):
            answer = followup
        else:
            # The first reply requested inspection; its tentative orders are
            # not a final decision if the second model call fails.
            answer = {"decision": "observe", "summary": "原始证据已调阅，等待下次巡查复核",
                      "accepted_facts": [], "orders": [], "new_branches": []}
    facts = [_verified_fact(run, row) for row in (answer.get("accepted_facts") or [])[:8]]
    facts = [row for row in facts if row]
    with run.lock:
        accepted = run.state.setdefault("accepted_facts", [])
        existing = {(row["evidence_id"], row["quote"]) for row in accepted}
        for fact in facts:
            if (fact["evidence_id"], fact["quote"]) not in existing:
                accepted.append(fact)
                run.state["last_progress_round"] = run.state["round"]
                run._monitor_last_progress = time.monotonic()
        for report in board["pending_reports"]:
            run._autonomous_seen_reports.add(report["id"])
            if report["id"] not in run.state.setdefault("reviewed_report_ids", []):
                run.state["reviewed_report_ids"].append(report["id"])
        run.state["last_commander_patrol"] = run.state["updated_at"]
        run._save()
    summary = _short(answer.get("summary") or "保持现有分支，继续观察", 500)
    run.update(manager_note=summary)
    run.emit("commander_decision", summary, detail={"decision": answer.get("decision", "observe"),
                                                    "accepted_facts": facts,
                                                    "reviewed_reports": [row["id"] for row in board["pending_reports"]]})
    decision_record = {"time": run.state["updated_at"], "trigger": trigger,
                       "summary": summary, "reviewed_reports": [row["id"] for row in board["pending_reports"]],
                       "orders": []}
    if answer.get("decision") == "direct":
        suggested = answer.get("parallelism")
        if type(suggested) is int:
            run.update(parallelism=max(1, min(run.state["max_parallel_agents"], suggested)))
        for order in (answer.get("orders") or [])[:12]:
            if not isinstance(order, dict):
                continue
            branch_id = str(order.get("branch_id") or "")
            operation = str(order.get("operation") or "")
            if operation not in {"continue", "pause", "resume", "redirect"}:
                continue
            try:
                branch = run.branch(branch_id)
            except KeyError:
                continue
            reason = _short(order.get("reason"), 260)
            if operation == "pause":
                if branch["status"] == "paused":
                    continue
                basis = str(order.get("basis") or "")
                own = _verified_fact(run, {"branch_id": branch_id,
                                           "evidence_id": order.get("basis_evidence_id"),
                                           "quote": order.get("basis_quote")})
                shared_id = str(order.get("shared_fact_id") or "")
                shared = any(fact["evidence_id"] == shared_id and fact["branch_id"] != branch_id
                             for fact in run.state.get("accepted_facts", []))
                if (len(reason) < 12 or not branch.get("steps") or not own
                        or basis not in {"own_disproof", "verified_redundancy"}
                        or basis == "verified_redundancy" and not shared):
                    run.emit("commander_order_rejected", f"保留 {branch_id}：暂停缺少该分支自身反证或已核对的重复依据",
                             branch_id, {"requested_reason": reason})
                    continue
                run.update_branch(branch_id, status="paused", progress=f"总指挥暂停：{reason}",
                                  assignment_version=branch.get("assignment_version", 0) + 1)
            elif operation in {"resume", "redirect", "continue"}:
                assignment = _short(order.get("assignment"), 500)
                if operation == "redirect" and not assignment:
                    continue
                requested = set(str(x) for x in (order.get("fact_ids") or []))
                handoff = [fact for fact in run.state["accepted_facts"] if fact["evidence_id"] in requested]
                prior = branch.get("handoff_facts", [])
                merged = prior + [fact for fact in handoff if fact not in prior]
                run.update_branch(branch_id, status="active",
                                  assignment=assignment or branch.get("assignment", ""),
                                  handoff_facts=merged,
                                  assignment_version=branch.get("assignment_version", 0) +
                                  (1 if operation == "redirect" or assignment else 0))
            decision_record["orders"].append({"branch_id": branch_id, "operation": operation,
                                              "reason": reason})
            run.emit("commander_order", f"{branch_id}：{operation}。{reason}", branch_id,
                     {"operation": operation, "assignment": order.get("assignment", "")})
        for proposal in (answer.get("new_branches") or [])[:4]:
            if not isinstance(proposal, dict):
                continue
            with run.lock:
                active = sum(b["status"] in {"active", "focused"} and b.get("kind") != "preflight"
                             for b in run.state["branches"])
                total = sum(b.get("kind") != "preflight" for b in run.state["branches"])
            if active >= run.state["parallelism"] or total >= 24:
                break
            parent = str(proposal.get("parent_id") or "") or None
            if parent:
                try:
                    run.branch(parent)
                except KeyError:
                    continue
            source = run.state["title"] + "\n" + run.state["challenge"]
            quote = str(proposal.get("source_quote") or "")
            if quote and quote.casefold() not in source.casefold():
                continue
            title = _short(proposal.get("title") or "新方向", 100)
            hypothesis = _short(proposal.get("hypothesis"), 400)
            if not hypothesis or any(b["hypothesis"] == hypothesis for b in run.state["branches"]):
                continue
            requested = set(str(x) for x in (proposal.get("fact_ids") or []))
            handoff = [fact for fact in run.state["accepted_facts"] if fact["evidence_id"] in requested]
            child = run.add_branch(title, hypothesis, _short(proposal.get("expected"), 300),
                                   parent=parent, first_action=proposal.get("first_action"),
                                   source_quote=quote)
            run.update_branch(child["id"], handoff_facts=handoff,
                              assignment_version=0)
            run.emit("handoff", f"{child['id']} 收到原题和 {len(handoff)} 条已核对事实",
                     child["id"], {"facts": handoff, "parent": parent})
    with run.lock:
        run.state.setdefault("commander_decisions", []).append(decision_record)
        run._save()
    run._autonomous_wake.set()


def _worker(run: Any, model: Any, tools: Any, branch_id: str) -> None:
    while (not run.cancel.is_set() and not run.state.get("candidate_flag")
           and not (run.state.get("platform") or {}).get("fully_solved")
           and time.monotonic() < run._autonomous_deadline):
        with run.lock:
            if run.state["round"] >= run.state["max_rounds"]:
                break
        if not run._branch_ready(branch_id):
            break
        try:
            report = run._agent_step(model, tools, branch_id)
        except Exception as exc:
            if run.cancel.is_set():
                break
            run.emit("agent_error", f"{branch_id} 工作异常：{type(exc).__name__}: {exc}", branch_id)
            run.update_branch(branch_id, status="paused", progress="执行异常，等待总指挥检查")
            run._autonomous_wake.set()
            break
        if report.get("skipped"):
            continue
        run._autonomous_wake.set()
        if (report.get("action") or {}).get("tool") == "none":
            run.cancel.wait(1)


def run_autonomous(run: Any, tools: Any) -> None:
    from engine import ModelClient, TCP_TOOL_RULES, TCP_DIALOGUE_RULES, TARGET_SCRIPT_RULES, DOCKER_PYTHON_RULES

    model = ModelClient(run)
    run._autonomous_wake = threading.Event()
    run._autonomous_seen_reports = {row["id"] for row in run.state.get("milestone_reports", [])
                                    if row["id"] in run.state.get("reviewed_report_ids", [])}
    run._autonomous_deadline = time.monotonic() + run.state["max_minutes"] * 60
    run.update(last_commander_patrol=None)
    needs_plan = not any(b.get("kind") != "preflight" for b in run.state["branches"])
    if needs_plan:
        run._preflight_rea(model, tools)
        if run.cancel.is_set() or run.state.get("candidate_flag"):
            return
        plan = model.ask(
            "你是 CTF 总指挥。认真解读原题题名、题面暗示和附件。返回 JSON："
            "{summary:'...',clues:[],hypotheses:[{title,source_quote,hypothesis,expected,"
            "first_action:{tool,args}}]}。给出 2 至 4 个真正不同、能实验区分的方向；"
            "source_quote 逐字引用题名或题面，实验需对应该假设。"
            "首步工具按目标协议选 http_request/http_batch/http_raw/tcp/tcp_dialogue，"
            "或附件的 list_files/read_file/elf_inspect/rea_analyze。"
            + TCP_TOOL_RULES + TCP_DIALOGUE_RULES + TARGET_SCRIPT_RULES + DOCKER_PYTHON_RULES +
            "不要编造工具结果或 flag；只输出 JSON，不输出私有思维链。",
            run._context(), "总指挥")
        plan = run._recover_initial_plan(model, plan)
        run.update(clues=[_short(x, 180) for x in (plan.get("clues") or [])[:12]],
                   manager_note=_short(plan.get("summary") or "已部署初始分支", 500))
        run.emit("manager", run.state["manager_note"])
        preflight = run.state.get("preflight", {}).get("branch_id")
        for row in plan["hypotheses"][:run.state["branch_limit"]]:
            if isinstance(row, dict):
                child = run.add_branch(str(row.get("title") or "待探索方向"),
                                       str(row.get("hypothesis") or ""),
                                       str(row.get("expected") or ""), parent=preflight,
                                       first_action=row.get("first_action"),
                                       source_quote=str(row.get("source_quote") or ""))
                run.update_branch(child["id"], handoff_facts=[], assignment_version=0)
        run.update(initial_plan_done=True)
    advisor_thread = None
    if run.state.get("research_enabled") and run.state.get("advisor", {}).get("status") == "idle":
        advisor_thread = threading.Thread(target=run._consult_advisor, args=(model,), daemon=True,
                                          name=f"advisor-{run.id}")
        advisor_thread.start()
    interval = max(1.0, float(run.state.get("patrol_interval_seconds", 30)))
    next_patrol = time.monotonic() + interval
    futures: dict[str, Any] = {}
    idle_reviewed = False
    review_retry_after = 0.0
    with ThreadPoolExecutor(max_workers=run.state["max_parallel_agents"]) as pool:
        while not run.cancel.is_set() and time.monotonic() < run._autonomous_deadline:
            if run.state.get("candidate_flag") or (run.state.get("platform") or {}).get("fully_solved"):
                break
            for branch_id, future in list(futures.items()):
                if future.done():
                    futures.pop(branch_id)
            with run.lock:
                active = [b for b in run.state["branches"] if b["status"] in {"active", "focused"}
                          and b.get("kind") != "preflight"]
            for branch in active:
                if branch["id"] not in futures and len(futures) < run.state["parallelism"]:
                    futures[branch["id"]] = pool.submit(_worker, run, model, tools, branch["id"])
            due = time.monotonic() >= next_patrol
            pending = any(row["id"] not in run._autonomous_seen_reports
                          for row in run.state.get("milestone_reports", []))
            if (due or pending or (not active and not futures and not idle_reviewed)) and time.monotonic() >= review_retry_after:
                try:
                    _commander_review(run, model, "子 Agent 突破上报" if pending else
                                      "所有分支暂时停止" if not active and not futures else "定时巡查")
                    idle_reviewed = not active and not futures
                    review_retry_after = 0.0
                except Exception as exc:
                    run.emit("model_error", f"总指挥巡查失败：{type(exc).__name__}: {exc}")
                    review_retry_after = time.monotonic() + interval
                next_patrol = time.monotonic() + interval
                continue
            if not active and not futures or run.state["round"] >= run.state["max_rounds"] or run._remaining_model_calls() == 0:
                break
            if active:
                idle_reviewed = False
            timeout = min(1.0, max(0.05, next_patrol - time.monotonic()))
            run._autonomous_wake.wait(timeout)
            run._autonomous_wake.clear()
    if advisor_thread:
        advisor_thread.join(timeout=0.1)

