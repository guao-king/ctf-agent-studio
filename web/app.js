const $ = (id) => document.getElementById(id);
const els = Object.fromEntries(["workspace","title","challenge","target","fileInput","fileList","dropzone","apiBase","apiKey","model","modelEffort","plannerThinking","branches","rounds","maxMinutes","maxModelCalls","modelMaxTokens","executionMode","researchEnabled","feedbackEnabled","reaEnabled","reaStatus","dockerField","dockerImage","localConsent","allowLocal","flagPattern","ctfyUrl","ctfyInstance","ctfyChallenge","ctfyQuestion","ctfyMode","ctfyCompetition","ctfyToken","startBtn","demoBtn","stopBtn","resumeBtn","viewToggle","runTitle","runSubtitle","runBadge","metricRound","metricBranches","metricElapsed","metricCalls","metricTokens","metricFlagLabel","metricFlag","managerNote","monitorStatus","advisorPanel","advisorNote","advisorLinks","reviewPanel","reviewCause","reviewDetails","branchBoard","graphViewport","graphLeft","graphRight","timeline","branchDetail","eventCount","toast","serverStatus"].map(id => [id, $(id)]));

let files = [];
let runId = null;
let state = null;
let events = [];
let lastSeq = 0;
let selectedBranch = null;
let pollBusy = false;
let toastTimer = null;
const evidenceContent = new Map();
const expandedEvidence = new Set();

function node(tag, className, content) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (content !== undefined && content !== null) item.textContent = String(content);
  return item;
}

function toast(message) {
  els.toast.textContent = message;
  els.toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove("show"), 4500);
}

async function api(path, options = {}) {
  const response = await fetch(path, {cache: "no-store", ...options});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function updateFiles(incoming) {
  for (const file of incoming) {
    if (file.size > 8 * 1024 * 1024) { toast(`${file.name} 超过 8 MiB`); continue; }
    if (files.length >= 20) { toast("最多添加 20 个附件"); break; }
    if (files.reduce((total, item) => total + item.size, 0) + file.size > 24 * 1024 * 1024) { toast("附件总量不能超过 24 MiB"); continue; }
    if (!files.some(x => x.name === file.name && x.size === file.size)) files.push(file);
  }
  renderFiles();
}

function renderFiles() {
  els.fileList.replaceChildren();
  files.forEach((file, index) => {
    const pill = node("span", "file-pill", `${file.name} · ${(file.size / 1024).toFixed(0)} KB`);
    const remove = node("button", "", "×");
    remove.type = "button";
    remove.setAttribute("aria-label", `移除 ${file.name}`);
    remove.addEventListener("click", () => { files.splice(index, 1); renderFiles(); });
    pill.append(remove);
    els.fileList.append(pill);
  });
}

function encodeFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve({name: file.name, data: String(reader.result).split(",", 2)[1]});
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

function setGraphFocus(enabled) {
  els.workspace.classList.toggle("graph-focus", enabled);
  els.viewToggle.textContent = enabled ? "显示输入" : "专注图谱";
  els.viewToggle.setAttribute("aria-label", enabled ? "显示题目输入面板" : "放大分支图谱");
}

async function start(mode) {
  if (mode === "live" && !els.challenge.value.trim() && !files.length) { toast("请先填写题面或上传附件"); return; }
  if (mode === "live" && (!els.apiBase.value.trim() || !els.model.value.trim())) { toast("请填写模型 API Base URL 和模型名称"); return; }
  if (els.executionMode.value === "local" && !els.allowLocal.checked && mode === "live") { toast("使用本机 Python 前请勾选明确授权"); return; }
  els.startBtn.disabled = true;
  els.demoBtn.disabled = true;
  els.startBtn.firstChild.textContent = "正在创建任务 ";
  try {
    const uploads = mode === "demo" ? [] : await Promise.all(files.map(encodeFile));
    const payload = {
      mode,
      title: mode === "demo" ? "第二次响应 · 演示题" : (els.title.value.trim() || "新题目"),
      challenge: mode === "demo" ? "某服务只有第二次请求才会显露不同信息。请先从题面暗示提出多个方向，再根据观察调整。" : els.challenge.value,
      target_url: mode === "demo" ? "" : els.target.value.trim(),
      files: uploads,
      api_base: mode === "demo" ? "" : els.apiBase.value.trim(),
      api_key: mode === "demo" ? "" : els.apiKey.value.trim(),
      model: mode === "demo" ? "" : els.model.value.trim(),
      reasoning_effort: mode === "demo" ? "" : els.modelEffort.value,
      planner_thinking: mode === "demo" ? "" : els.plannerThinking.value,
      model_max_tokens: Number(els.modelMaxTokens.value),
      branch_limit: Number(els.branches.value),
      orchestration_mode: "autonomous",
      max_rounds: Number(els.rounds.value),
      max_minutes: Number(els.maxMinutes.value),
      max_model_calls: els.maxModelCalls.value.trim() ? Number(els.maxModelCalls.value) : null,
      research_enabled: mode === "live" && els.researchEnabled.checked,
      rea_enabled: mode === "live" && els.reaEnabled.checked,
      feedback_enabled: mode === "live" && els.feedbackEnabled.checked,
      execution_mode: mode === "demo" ? "disabled" : els.executionMode.value,
      docker_image: els.dockerImage.value.trim() || "python:3.13-slim",
      allow_local_execution: mode === "live" && els.executionMode.value === "local" && els.allowLocal.checked,
      flag_pattern: els.flagPattern.value.trim(),
      platform: mode === "live" && els.ctfyUrl.value.trim() ? {
        url: els.ctfyUrl.value.trim(), instance_id: els.ctfyInstance.value.trim(),
        challenge_id: els.ctfyChallenge.value.trim(), question_id: els.ctfyQuestion.value.trim(),
        question_mode: els.ctfyMode.value, competition_id: els.ctfyCompetition.value.trim()
      } : null,
      ctfy_token: mode === "live" ? els.ctfyToken.value.trim() : ""
    };
    const result = await api("/api/runs", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload)});
    runId = result.id;
    localStorage.setItem("ctfAgentLastRun", runId);
    const runUrl = new URL(location.href);
    runUrl.searchParams.set("run", runId);
    history.replaceState(null, "", runUrl);
    localStorage.setItem("ctfAgentApiBase", els.apiBase.value.trim());
    localStorage.setItem("ctfAgentModel", els.model.value.trim());
    localStorage.setItem("ctfAgentResearchEnabled", String(els.researchEnabled.checked));
    localStorage.setItem("ctfAgentReaEnabled", String(els.reaEnabled.checked));
    localStorage.setItem("ctfAgentFeedbackEnabled", String(els.feedbackEnabled.checked));
    els.apiKey.value = "";
    els.ctfyToken.value = "";
    state = null; events = []; lastSeq = 0; selectedBranch = null;
    evidenceContent.clear(); expandedEvidence.clear();
    setGraphFocus(true);
    await poll();
  } catch (error) {
    toast(error.message);
  } finally {
    els.startBtn.disabled = false;
    els.demoBtn.disabled = false;
    els.startBtn.firstChild.textContent = "启动多 Agent 探索 ";
  }
}

async function resumeRun() {
  if (!runId || !state) return;
  if (!els.apiBase.value.trim() || !els.model.value.trim()) { toast("续跑前请填写模型 API 地址和模型名称"); return; }
  if (state.platform && !els.ctfyToken.value.trim()) { toast("CTFy 任务续跑前请重新填写平台令牌"); return; }
  els.resumeBtn.disabled = true;
  try {
    await api(`/api/runs/${runId}/resume`, {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({api_base: els.apiBase.value.trim(), api_key: els.apiKey.value.trim(),
        model: els.model.value.trim(), reasoning_effort: els.modelEffort.value,
        planner_thinking: els.plannerThinking.value,
        model_max_tokens: Number(els.modelMaxTokens.value),
        ctfy_token: els.ctfyToken.value.trim(),
        research_enabled: els.researchEnabled.checked,
        rea_enabled: els.reaEnabled.checked,
        feedback_enabled: els.feedbackEnabled.checked,
        max_model_calls: els.maxModelCalls.value.trim() ? Number(els.maxModelCalls.value) : null,
        extra_rounds: Number(els.rounds.value), extra_minutes: Number(els.maxMinutes.value)})});
    els.apiKey.value = "";
    els.ctfyToken.value = "";
    toast("已沿原任务继续探索，旧证据与分支已保留");
    await poll();
  } catch (error) { toast(error.message); els.resumeBtn.disabled = false; }
}

async function poll() {
  if (!runId || pollBusy) return;
  pollBusy = true;
  try {
    const [latest, newEvents] = await Promise.all([api(`/api/runs/${runId}`), api(`/api/runs/${runId}/events?after=${lastSeq}`)]);
    state = latest;
    events.push(...newEvents);
    if (events.length > 200) events = events.slice(-200);
    if (newEvents.length) lastSeq = newEvents[newEvents.length - 1].seq;
    render();
  } catch (error) {
    toast(`读取任务失败：${error.message}`);
  } finally { pollBusy = false; }
}

function statusText(status) {
  return {queued: "排队", running: "运行中", stopping: "停止中", stopped: "已停止", candidate: "候选待验证", proof_ready: "利用待平台验证", solved: "平台已确认", completed: "已结束", demo_completed: "演示完成", error: "出错", interrupted: "已中断"}[status] || status;
}

function branchStatus(status) {
  return {active: "探索中", focused: "重点探索", paused: "已暂停", stalled: "已停损", done: "已完成", error: "出错"}[status] || status;
}

function checkerVerdict(platform) {
  const check = platform?.last_check;
  if (check?.already_solved && check.question_id === platform?.question_id) return "已解题复测";
  if (platform?.fully_solved || platform?.solved_questions?.includes(platform?.question_id)) return "已通过";
  if (!check || check.question_id !== platform.question_id) return "待验证";
  if (check.error) return "调用失败";
  if (check.timed_out) return "校验超时";
  return check.passed ? "已通过" : "未通过，继续探索";
}

function render() {
  if (!state) return;
  els.runTitle.textContent = state.title;
  const checkedBefore = state.platform?.last_check?.already_solved;
  const runStatus = state.status === "solved" && checkedBefore ? "平台已确认（已解题复测）" : statusText(state.status);
  els.runSubtitle.textContent = `${state.mode === "demo" ? "交互演示" : (state.target_url || "附件题")} · ${state.id} · ${runStatus}`;
  els.runBadge.textContent = state.status.toUpperCase();
  els.runBadge.className = `run-badge ${state.status}`;
  els.stopBtn.disabled = !["queued", "running"].includes(state.status);
  els.resumeBtn.disabled = !["candidate", "proof_ready", "completed", "stopped", "error", "interrupted"].includes(state.status) || state.mode === "demo";
  els.metricRound.textContent = String(state.round || 0).padStart(2, "0");
  els.metricBranches.textContent = String(state.branches.filter(branch => branch.kind !== "preflight").length).padStart(2, "0");
  const startMs = Date.parse(state.created_at || "");
  const endMs = ["queued", "running", "stopping"].includes(state.status) ? Date.now() : Date.parse(state.updated_at || "");
  const elapsedSeconds = Number.isFinite(startMs) && Number.isFinite(endMs) ? Math.max(0, Math.floor((endMs - startMs) / 1000)) : null;
  els.metricElapsed.textContent = elapsedSeconds == null ? "—" : `${String(Math.floor(elapsedSeconds / 60)).padStart(2, "0")}:${String(elapsedSeconds % 60).padStart(2, "0")}`;
  els.metricElapsed.title = `时间预算 ${state.max_minutes || 30} 分钟；运行中按墙钟时间计`;
  els.metricCalls.textContent = state.max_model_calls == null
    ? Number(state.model_calls || 0).toLocaleString()
    : `${Number(state.model_calls || 0).toLocaleString()} / ${Number(state.max_model_calls).toLocaleString()}`;
  els.metricTokens.textContent = Number(state.tokens || 0).toLocaleString();
  const checker = state.platform?.question_mode === "checker";
  const proof = !!state.proof_candidate && !state.platform;
  els.metricFlagLabel.textContent = checker || proof ? "漏洞利用验证" : "flag 候选";
  els.metricFlag.textContent = checker ? checkerVerdict(state.platform) : proof ? "待平台验证" : (state.candidate_flag?.value || "尚无");
  els.metricFlag.title = checker ? `以平台可信 checker 为准${state.platform?.last_check?.at ? " · 最近验证 " + state.platform.last_check.at : ""}` : proof ? "等待平台可信 checker 验证" : (state.candidate_flag?.value || "");
  els.managerNote.textContent = state.manager_note || "等待决策";
  const monitor = state.monitor || {};
  const checked = monitor.last_check ? new Date(monitor.last_check).toLocaleTimeString("zh-CN", {hour12: false}) : "等待首次巡检";
  const working = Object.keys(monitor.working || {}).length;
  const repeatedError = monitor.repeated_failure?.count || 0;
  const autonomous = state.orchestration_mode === "autonomous";
  const patrolAt = state.last_commander_patrol ? new Date(state.last_commander_patrol).toLocaleTimeString("zh-CN", {hour12: false}) : "等待首次巡查";
  els.monitorStatus.textContent = autonomous
    ? `总指挥每 30 秒巡查 · 上次 ${patrolAt} · 突破立即上报 · 子 Agent ${monitor.active_branches?.length || 0} 个 · 执行中 ${working}`
    : `每 5 秒巡检 · ${checked} · 活动 ${monitor.active_branches?.length || 0} · 执行中 ${working} · 拦截重复 ${monitor.blocked_duplicates || 0}${repeatedError >= 2 ? ` · 脚本同错 ${repeatedError} 次` : ""}${monitor.attention ? " · 需要复核" : ""}`;
  els.monitorStatus.title = autonomous ? "5 秒活动采样只更新状态；总指挥每 30 秒决策，突破上报会立即唤醒总指挥" : [monitor.last_decision, monitor.repeated_failure?.error].filter(Boolean).join("\n") || "总指挥定时检查分支进展";
  renderAdvisor();
  renderReview();
  renderBranches();
  renderTimeline();
  renderDetail();
}

function renderReview() {
  els.reviewPanel.hidden = !state.feedback_enabled;
  if (!state.feedback_enabled) return;
  const review = state.final_review || state.reviews?.at(-1);
  els.reviewCause.textContent = review ? `${review.stuck_at}：${review.cause}` : "运行中将定期检查卡点";
  els.reviewDetails.replaceChildren();
  if (!review) return;
  const summary = review.trigger ? `第 ${review.round} 轮复盘 · ${review.trigger}` :
    `本次共 ${review.rounds} 轮 · ${review.requests} 次请求 · ${review.model_calls} 次模型调用`;
  els.reviewDetails.append(node("p", "", summary));
  if (review.evidence_ids?.length) els.reviewDetails.append(node("p", "", `依据：${review.evidence_ids.join("、")}`));
  if (review.next_tests?.length) {
    const list = node("ul", "");
    review.next_tests.forEach(step => list.append(node("li", "", step)));
    els.reviewDetails.append(node("span", "detail-label", "建议下一步"), list);
  }
  if (review.avoid?.length) els.reviewDetails.append(node("p", "", `停止重复：${review.avoid.join("；")}`));
}

function renderAdvisor() {
  els.advisorPanel.hidden = !state.research_enabled;
  if (!state.research_enabled) return;
  const advisor = state.advisor || {};
  els.advisorNote.textContent = advisor.summary || (advisor.status === "searching" ? "正在查找公开同类题目…" : "将在首轮探索后检索同类题目");
  els.advisorLinks.replaceChildren();
  for (const result of advisor.results || []) {
    let url;
    try { url = new URL(result.url); } catch { continue; }
    if (!["https:", "http:"].includes(url.protocol)) continue;
    const row = node("div", "advisor-result");
    const link = node("a", "", `${result.id} · ${result.title}`);
    link.href = url.href;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    row.append(link, node("p", "", result.snippet));
    const suggestion = (advisor.suggestions || []).find(item => item.source_id === result.id);
    if (suggestion) row.append(node("small", "", `借鉴：${suggestion.similarity}；区别：${suggestion.difference}；可试：${suggestion.next_test}`));
    els.advisorLinks.append(row);
  }
}

function renderBranches() {
  els.branchBoard.replaceChildren();
  if (!state.branches.length) {
    const empty = node("div", "empty-state");
    empty.append(node("div", "empty-symbol", "◇"), node("strong", "", "正在解读题目"), node("p", "", "总指挥会建立多条可检验的方向。"));
    els.branchBoard.append(empty);
    return;
  }
  if (!selectedBranch || !state.branches.find(b => b.id === selectedBranch)) selectedBranch = state.branches[0].id;
  const byId = new Map(state.branches.map(branch => [branch.id, branch]));
  const children = new Map(state.branches.map(branch => [branch.id, []]));
  const roots = [];
  for (const branch of state.branches) {
    if (branch.parent && children.has(branch.parent)) children.get(branch.parent).push(branch);
    else roots.push(branch);
  }
  const width = 184, height = 118, row = 144, column = 230;
  const positions = new Map();
  let leaf = 0;
  function position(branch) {
    const descendants = children.get(branch.id) || [];
    const childRows = descendants.map(position);
    const y = childRows.length ? (childRows[0] + childRows.at(-1)) / 2 : 26 + leaf++ * row;
    positions.set(branch.id, {x: 196 + Math.max(0, Math.min(3, Number(branch.depth) || 0)) * column, y});
    return y;
  }
  roots.forEach(position);
  const firstRoot = positions.get(roots[0].id);
  const lastRoot = positions.get(roots.at(-1).id);
  const rootHeight = 88, rootWidth = 136;
  const rootY = (firstRoot.y + lastRoot.y) / 2 + (height - rootHeight) / 2;
  const stageWidth = Math.max(550, ...[...positions.values()].map(point => point.x + width + 26));
  const stageHeight = Math.max(250, ...[...positions.values()].map(point => point.y + height + 28));
  els.branchBoard.style.width = `${stageWidth}px`;
  els.branchBoard.style.height = `${stageHeight}px`;
  const selectedRoute = new Set();
  let ancestor = selectedBranch;
  while (ancestor && byId.has(ancestor) && !selectedRoute.has(ancestor)) {
    selectedRoute.add(ancestor);
    ancestor = byId.get(ancestor).parent;
  }
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "graph-lines");
  svg.setAttribute("width", stageWidth);
  svg.setAttribute("height", stageHeight);
  svg.setAttribute("viewBox", `0 0 ${stageWidth} ${stageHeight}`);
  svg.setAttribute("aria-hidden", "true");
  for (const branch of state.branches) {
    const target = positions.get(branch.id);
    const parent = branch.parent ? positions.get(branch.parent) : null;
    const sourceX = parent ? parent.x + width : 24 + rootWidth;
    const sourceY = parent ? parent.y + height / 2 : rootY + rootHeight / 2;
    const targetY = target.y + height / 2;
    const bend = Math.max(16, (target.x - sourceX) * 0.48);
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", `M ${sourceX} ${sourceY} C ${sourceX + bend} ${sourceY}, ${target.x - bend} ${targetY}, ${target.x} ${targetY}`);
    path.setAttribute("class", `graph-edge ${branch.status}${selectedRoute.has(branch.id) ? " selected" : ""}`);
    svg.append(path);
  }
  els.branchBoard.append(svg);
  const taskNode = node("div", "graph-root");
  taskNode.style.left = "24px";
  taskNode.style.top = `${rootY}px`;
  taskNode.append(node("span", "root-kicker", "任务起点"), node("strong", "", state.title), node("small", "", `${state.clues.length} 条题面线索`));
  els.branchBoard.append(taskNode);
  for (const branch of state.branches) {
    const point = positions.get(branch.id);
    const card = node("button", `branch-card graph-node ${branch.status} ${selectedBranch === branch.id ? "selected" : ""}`);
    card.type = "button";
    card.style.left = `${point.x}px`;
    card.style.top = `${point.y}px`;
    if (selectedBranch === branch.id) card.setAttribute("aria-current", "true");
    card.setAttribute("aria-label", `查看分支 ${branch.id} ${branch.title}`);
    const top = node("div", "branch-top");
    top.append(node("span", "branch-id", branch.id), node("span", "branch-state", branch.pending_payload ? "待发送载荷" : branchStatus(branch.status)));
    const footer = node("div", "branch-footer");
    footer.append(node("span", "", `${branch.steps} 次实验`), node("span", branch.parent ? "branch-parent" : "", branch.parent ? `来自 ${branch.parent}` : "初始方向"));
    card.append(top, node("h4", "", branch.title), node("p", "", branch.hypothesis), footer);
    card.addEventListener("click", () => {
      selectedBranch = branch.id;
      renderBranches();
      renderDetail();
      if (window.matchMedia("(max-width: 1180px)").matches) els.branchDetail.scrollIntoView({behavior: "smooth", block: "nearest"});
    });
    els.branchBoard.append(card);
  }
}

function renderTimeline() {
  els.timeline.replaceChildren();
  els.eventCount.textContent = `${lastSeq} EVENTS`;
  if (!events.length) { els.timeline.append(node("div", "timeline-placeholder", "等待新的调度与工具观察。")); return; }
  const labels = {manager: "总指挥", commander_patrol: "总指挥巡查", commander_inspect: "总指挥查证", commander_decision: "总指挥判断", commander_order: "总指挥命令", milestone: "子 Agent 交接报告", handoff: "新分支交接", advisor: "军师", review: "复盘员", model_wait: "模型等待", system: "系统", round: "新一轮", branch_created: "新分支", agent_decision: "探索 Agent", tool_result: "工具观察", request_reused: "复用观察", submission: "平台提交", proof_check: "漏洞利用验证", model_error: "模型回复", agent_error: "Agent 错误", flag_candidate: "flag 候选", error: "运行错误"};
  for (const event of [...events].reverse()) {
    const item = node("div", `event ${event.kind}`);
    const timestamp = node("div", "event-time", event.time
      ? new Date(event.time).toLocaleTimeString("zh-CN", {hour12: false}) : "");
    const body = node("div", "event-body");
    body.append(node("span", "event-label", `${labels[event.kind] || event.kind}${event.branch ? " / " + event.branch : ""}`), node("p", "", event.message));
    if (event.detail && Object.keys(event.detail).length) {
      const details = node("details", "");
      details.append(node("summary", "", "查看结构化记录"), node("pre", "", JSON.stringify(event.detail, null, 2)));
      body.append(details);
    }
    item.append(timestamp, body);
    els.timeline.append(item);
  }
}

function detailBlock(label, value) {
  const block = node("div", "detail-block");
  block.append(node("span", "detail-label", label), node("p", "", value || "—"));
  return block;
}

function renderDetail() {
  els.branchDetail.replaceChildren();
  if (!state || !selectedBranch) { els.branchDetail.append(node("div", "detail-placeholder", "选择一个分支，查看它的假设、实验与真实观察。")); return; }
  const branch = state.branches.find(b => b.id === selectedBranch);
  if (!branch) return;
  els.branchDetail.append(node("h4", "detail-title", branch.title), node("div", "detail-meta", `${branch.id} / ${branchStatus(branch.status)} / 深度 ${branch.depth}${branch.parent ? " / 来自 " + branch.parent : ""}`), detailBlock("题面原文", branch.source_quote || "未关联题面原文"), detailBlock("核心假设", branch.hypothesis), detailBlock("预期可观察信号", branch.expected), detailBlock("当前进展", branch.progress));
  if (branch.assignment) els.branchDetail.append(detailBlock("总指挥最新任务", branch.assignment));
  if (branch.working_notes && (branch.working_notes.observed?.length || branch.working_notes.ruled_out?.length || branch.working_notes.next_goal)) {
    const notes = branch.working_notes;
    els.branchDetail.append(detailBlock("子 Agent 工作笔记", [
      ...(notes.observed || []).map(x => `观察：${x}`),
      ...(notes.ruled_out || []).map(x => `已排除：${x}`),
      notes.next_goal ? `下一目标：${notes.next_goal}` : ""
    ].filter(Boolean).join("\n")));
  }
  if (branch.handoff_facts?.length) els.branchDetail.append(detailBlock("交接的已核对事实", branch.handoff_facts.map(f => `${f.evidence_id} ${f.quote}（范围：${f.limits || "未说明"}）`).join("\n")));
  const milestone = (state.milestone_reports || []).findLast(r => r.id === branch.latest_report);
  if (milestone) els.branchDetail.append(detailBlock("子 Agent 最新交接报告", `${milestone.claim}\n证据 ${milestone.evidence_id}：${milestone.quote}\n原文核对：${milestone.grounded ? "通过" : "未通过"}\n边界：${milestone.limits || "未说明"}\n下一难点：${milestone.next_blocker || "未说明"}`));
  if (branch.pending_payload) els.branchDetail.append(detailBlock("待发送载荷", `${branch.pending_payload.path} · ${branch.pending_payload.size} 字节；下一步需向靶机验证`));
  if (state.proof_candidate?.read_branch === branch.id) {
    const proof = state.proof_candidate;
    els.branchDetail.append(detailBlock("目标状态证据", `${proof.write_evidence_id} 写入 → ${proof.read_evidence_id} 在 ${proof.read_path} 读回变化${proof.state_field ? "（" + proof.state_field + "）" : ""}`),
                            detailBlock("平台 checker", state.platform ? checkerVerdict(state.platform) : "待平台验证"));
  }
  const history = node("div", "detail-block");
  history.append(node("span", "detail-label", `实验记录 / ${branch.history.length}`));
  if (!branch.history.length) history.append(node("p", "", "尚未执行实验。"));
  for (const step of branch.history) {
    const item = node("div", "history-item");
    item.append(node("b", "", step.decision), node("code", "", `${step.action?.tool || step.action || "行动"} → ${step.observation}`));
    if (step.evidence_id) {
      const button = node("button", "view-toggle", `查看完整观察 ${step.evidence_id}`);
      button.type = "button";
      button.addEventListener("click", async () => {
        try {
          if (expandedEvidence.has(step.evidence_id)) expandedEvidence.delete(step.evidence_id);
          else {
            if (!evidenceContent.has(step.evidence_id)) {
              const result = await api(`/api/runs/${runId}/evidence/${step.evidence_id}`);
              evidenceContent.set(step.evidence_id, result.content);
            }
            expandedEvidence.add(step.evidence_id);
          }
          renderDetail();
        } catch (error) { toast(error.message); }
      });
      item.append(button);
      if (expandedEvidence.has(step.evidence_id)) item.append(node("pre", "", evidenceContent.get(step.evidence_id) || ""));
    }
    history.append(item);
  }
  els.branchDetail.append(history);
}

async function stopRun() {
  if (!runId) return;
  try { await api(`/api/runs/${runId}/stop`, {method: "POST"}); await poll(); }
  catch (error) { toast(error.message); }
}

function init() {
  els.apiBase.value = localStorage.getItem("ctfAgentApiBase") || "";
  els.model.value = localStorage.getItem("ctfAgentModel") || "";
  els.researchEnabled.checked = localStorage.getItem("ctfAgentResearchEnabled") === "true";
  els.reaEnabled.checked = localStorage.getItem("ctfAgentReaEnabled") !== "false";
  els.feedbackEnabled.checked = localStorage.getItem("ctfAgentFeedbackEnabled") !== "false";
  els.dropzone.addEventListener("click", () => els.fileInput.click());
  els.dropzone.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); els.fileInput.click(); } });
  els.fileInput.addEventListener("change", () => { updateFiles(els.fileInput.files); els.fileInput.value = ""; });
  for (const type of ["dragenter", "dragover"]) els.dropzone.addEventListener(type, e => { e.preventDefault(); els.dropzone.classList.add("dragging"); });
  for (const type of ["dragleave", "drop"]) els.dropzone.addEventListener(type, e => { e.preventDefault(); els.dropzone.classList.remove("dragging"); });
  els.dropzone.addEventListener("drop", e => updateFiles(e.dataTransfer.files));
  els.executionMode.addEventListener("change", () => { els.dockerField.hidden = els.executionMode.value !== "docker"; els.localConsent.hidden = els.executionMode.value !== "local"; });
  els.startBtn.addEventListener("click", () => start("live"));
  els.demoBtn.addEventListener("click", () => start("demo"));
  els.stopBtn.addEventListener("click", stopRun);
  els.resumeBtn.addEventListener("click", resumeRun);
  els.viewToggle.addEventListener("click", () => setGraphFocus(!els.workspace.classList.contains("graph-focus")));
  els.graphLeft.addEventListener("click", () => els.graphViewport.scrollBy({left: -310, behavior: "smooth"}));
  els.graphRight.addEventListener("click", () => els.graphViewport.scrollBy({left: 310, behavior: "smooth"}));
  api("/api/health").then(health => {
    els.serverStatus.textContent = "服务已连接";
    els.reaStatus.textContent = health.rea_ready ? "REA 已就绪：上传 ELF 后可由分支调用" : "REA 未就绪：请运行 scripts/setup_rea_wsl.sh 后刷新页面";
    els.reaEnabled.disabled = !health.rea_ready;
    if (!health.rea_ready) els.reaEnabled.checked = false;
  }).catch(() => { els.serverStatus.textContent = "服务未连接"; els.reaStatus.textContent = "无法检查 REA 环境"; });
  const requested = new URLSearchParams(location.search).get("run");
  const previous = requested && /^[a-f0-9]{12}$/.test(requested) ? requested : localStorage.getItem("ctfAgentLastRun");
  if (previous && /^[a-f0-9]{12}$/.test(previous)) { runId = previous; poll(); }
  setInterval(poll, 1200);
}

init();
