# FORK / CTF Agent Studio

一个可在本地运行的多 Agent CTF 解题研究原型。它把题面拆成独立假设，让探索 Agent 并行实验；总指挥根据简短进度表和原始证据调整方向。浏览器界面展示可点击的分支图、调度事件和工具观察。

**English:** A local, evidence-aware multi-agent CTF solving prototype with an interactive branch graph, a supervisory commander, optional public-writeup research, and a JSON API.

> **项目状态：研究原型。** 本仓库整理自 2026-11-09 留存的隔离源码快照。2026-12-01 在 Windows / Python 3.13 上运行了 149 项本地测试，全部通过。测试主要使用模拟模型和本地目标，不能据此推断真实比赛的稳定解题率，也没有证据证明它优于直接使用 Codex 或其他 Agent。

## 核心设计

```mermaid
flowchart LR
    Q[题面与附件] --> C[总指挥：读线索、定假设]
    C --> W1[探索分支 A]
    C --> W2[探索分支 B]
    C --> W3[探索分支 C]
    W1 --> E[工具观察与证据文件]
    W2 --> E
    W3 --> E
    E --> R[突破报告 / 卡点报告]
    R --> C
    A[联网军师：公开资料] --> C
    C --> U[分支图与事件时间线]
    E --> U
```

- **分支隔离：** 每个探索方向保留自己的假设、实验记录和工作笔记，避免一个方向的反复试错淹没其他方向。
- **证据交接：** 子 Agent 可上报突破或卡点；报告关联本分支的工具证据。总指挥可以按需读取原始观察，再决定继续、暂停、转向或新增分支。
- **异步调度：** 子 Agent 工作时，总指挥定期查看摘要；突破报告可触发提前查看。一个分支有进展，不会自动停止其他仍有价值的分支。
- **可视化：** 点击分支图节点可查看题面依据、假设、实验和证据；时间线显示总指挥、军师、工具与复盘事件。界面展示的是模型生成的决策摘要，不是模型私有思维链。

实现细节见 [架构说明](docs/architecture.md)。

## 运行

需要 Python 3.11 或更新版本；基础界面与演示模式仅用 Python 标准库。

```powershell
python app.py
```

Windows 也可以双击 `start.cmd`。程序只监听 `127.0.0.1`，默认打开 `http://127.0.0.1:8765/`；若端口被占用，以终端打印的实际地址为准。

1. **先看演示：** 点击“查看交互演示”，无需模型密钥。
2. **再跑真实题：** 填写题名、完整题面、可选的 HTTP/TCP 目标或附件；填写兼容 `/chat/completions` 的模型 API Base URL、模型 ID 和 API Key。
3. 在高级选项中选择分支数量、时间预算、工具执行环境，以及是否启用联网军师、复盘或 REA。

模型密钥和可选 CTFy 令牌不会写入运行状态文件；**题目、附件、工具响应和候选 Flag 会保存在本地 `runs/`**，请自行保护该目录。运行生成的文件已被 `.gitignore` 排除。

### 可选工具

| 能力 | 条件 |
| --- | --- |
| HTTP/TCP 交互、附件读取、ZIP 展开 | 内置；在线工具限定到题目填写的目标 |
| Agent 生成的 Python 代码 | 默认禁用；可选 Docker 隔离或明确开启本机执行 |
| ELF 静态信息与 REA 分析 | 需要相应本地工具；REA、Ghidra 不包含在仓库中 |
| CTFy 平台验题 | 需要赛事平台地址、实例信息和自己的令牌 |
| 联网军师 | 可选；搜索公开同类资料，使用前应遵守赛规 |

如需使用 REA，在运行前设置 `CTF_REA_BIN`、`CTF_REA_PYTHON`、`CTF_REA_GHIDRA`；Windows 下可按需设置 `CTF_REA_WSL_DISTRO`。这些路径应指向你自己的 REA、Python 和 Ghidra 安装位置。

## 本地 API

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| `GET` | `/api/health` | 服务状态与可选工具就绪状态 |
| `POST` | `/api/runs` | 创建任务；`mode` 可为 `demo` 或 `live` |
| `GET` | `/api/runs` | 最近任务 |
| `GET` | `/api/runs/{id}` | 任务状态与分支树 |
| `GET` | `/api/runs/{id}/events?after=0` | 增量事件 |
| `GET` | `/api/runs/{id}/evidence/{evidence_id}` | 原始工具观察 |
| `POST` | `/api/runs/{id}/stop` | 停止任务 |
| `POST` | `/api/runs/{id}/resume` | 为已有任务补充预算并续跑 |

真实任务可通过界面提交；接口参数和限制以 [`app.py`](app.py) 中的 `_validate` 为准。附件需以 Base64 放入 `files` 数组。不要把含密钥的请求或运行记录提交到公开仓库。

## 测试与范围

```powershell
python -m unittest discover -q
```

本快照的 149 项测试覆盖分支调度、证据归属、工具范围、REA 接口、CTFy checker 模拟和部分失败恢复。它们不能代替多次真实题对照实验。当前已知差距与复盘见 [验证记录](docs/evaluation.md)。

## 代码结构

| 文件 | 职责 |
| --- | --- |
| `app.py`, `web/` | 本地服务、JSON API、分支图界面 |
| `engine.py` | 运行状态、模型调用、工具和证据记录 |
| `autonomous.py` | 子 Agent、总指挥与交接调度 |
| `research.py` | 可选公开资料检索 |
| `rea_bridge.py`, `elf_inspect.py` | 可选二进制分析 |
| `ctfy_agent.py`, `ctfy_client.py` | 可选赛事平台适配 |
| `target_script.py` | 限定目标的 HTTP 脚本工具 |

## 设计参考

项目参考了 [D-CIPHER / NYU CTF Agents](https://github.com/NYU-LLM-CTF/nyuctf_agents) 的角色分工、[EnIGMA](https://swe-agent.com/0.7/usage/enigma/) 的交互思路，以及 [sapper-v2](https://github.com/N1nEmAn/sapper-v2) 的共享事实与故障恢复思路。REA 是可选外部工具，不随本仓库分发。
