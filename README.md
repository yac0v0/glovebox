# 🧤 Glovebox

[English](README.en.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

> 一块连接无尘车间的玻璃，玻璃上有可以工作的手套。
> AI 在车间里干活，你在玻璃外观察、选择、审核。

Glovebox 是一个 **MCP 内置 Skill 库 + 可视化工作台**。你在任意 Agent（DSH、Claude Code、Codex、ZCode 等）里给 AI 下任务，AI 通过工作台的 MCP 执行；你在工作台上实时看到它调用了哪些 MCP、每个 MCP 用了哪本内置 Skill，并可通过预定义的选择动作干预。成功经验经你审核后沉淀为手册，库越用越厚。

工作台本身不执行、不思考：脑子借宿主 Agent 的，手借工具链 MCP 的，Glovebox 只占中间的调度台和手册库。

## 为什么

现在 Skill 与 MCP 是两个独立生态，靠模型即兴缝合：不提醒就不调用、Skill 质量参差、组合靠现场编、执行黑盒、经验不沉淀。现有路由工具只把说明书递给 Agent；Glovebox 做剩下那截：**绑定、优先级、失败换路、审核入库、经验沉淀**。

## 核心机制

- **关键词与标签路由**：任务关键词唤醒手册，MCP 进 Skill 库按标签（领域/能力/优先）自动路由，查表匹配，不靠 Agent 自觉。
- **三梯队选择**：① 已绑定的 Skill 优先 → ② 同标签自动匹配 → ③ 相邻标签探路（如逆向失败切渗透 Skill 开路）→ ④ 通用兜底。
- **多样性绑定**：同一本手册可在多个 MCP 内同时优先，绑定多对多；优先级是组合的属性，每对组合的成功率独立记、独立排。
- **多 MCP 优先级**：硬过滤（能力/手册/权限）后按组合成功率、成本、队列打分，排序与理由全摊开，你可调序或指定。
- **选择模式开关**：默认 AI 自主选择 MCP 与 Skill，开关可切用户选择；高风险动作强制确认；经验入库永远由你确认。
- **入库流水线**：MCP 入库走探针检查（工具清单快照哈希、权限分级、试跑）后进试用；Skill 入库走格式审、安全扫、查重、回放验证、人工审核。**AI 只能提议添加 MCP，不能自己添加**，批准键只在你手里。
- **链式调用留痕**：MCP 调 MCP 再调 MCP，深度上限三层，权限只缩不放，每一跳在玻璃上可见。

## 架构

兼容性好、轻量化优先：

| 层 | 选型 | 理由 |
| --- | --- | --- |
| 内核 | Rust（`glovebox-core`） | 注册表、路由、入库状态机与壳解耦，可独立测试 |
| 存储 | SQLite（bundled） | 单文件、零运维、资产本地可迁移 |
| 桌面壳 | Tauri 2 | 系统 WebView，不打包 Chromium，体积小 |
| 前端 | 原生 Web（零构建） | 无框架负担，浏览器可直接预览 |
| 对外接口 | 工作台 MCP server（stdio）+ CLI | 宿主无关，任何 Agent 都能接 |

CLI 二进制约 2.7 MB（release，strip 后）。

## 快速开始

```bash
cargo build --release -p glovebox
./target/release/glovebox --db glovebox.db seed
./target/release/glovebox --db glovebox.db route "逆向 SampleApp.exe 找授权校验逻辑"
./target/release/glovebox --db glovebox.db list
```

接宿主 Agent（以 MCP stdio 为例）：

```json
{
  "mcpServers": {
    "glovebox": {
      "command": "glovebox",
      "args": ["--db", "/path/to/glovebox.db", "mcp"]
    }
  }
}
```

工作台 MCP 工具（24）：`route_task`、`start_run`、`report_checkpoint`、`fail_and_reroute`、`complete_run`、`run_trajectory`、`report_outcome`、`submit_skill_draft`、`propose_add_mcp`、`list_library`、`load_skill`、`doctor`、`guardrail_check`、`fault_injection`、`advance_stage`、`list_registry`、`classify_intent`、`export_checkpoint`、`chain_call`、`replay_skills`、`similar_report`、`gateway_search`、`gateway_inspect`、`gateway_call`（intervene/backup/restore/registry-install 只在 CLI/工作台，Agent 不能自批、不能整库导出）。

添加 MCP 与手册：

```bash
./target/release/glovebox add-mcp "My MCP" my-mcp --stdio --tags 逆向
./target/release/glovebox probe <mcp-id> --deep <只读工具>   # 深探针真调用，桥宿主没起不转正
./target/release/glovebox ingest-skill examples/skills/license-check-reverse.md
./target/release/glovebox proposals
./target/release/glovebox approve-proposal <id>
```

桌面端：

```bash
cd src-tauri && cargo build --release
```

前端预览：直接用浏览器打开 `frontend/index.html`（样例数据）。

## 状态

v0.1 内核：注册表、标签路由、组合成功率、stdio+HTTP MCP 探针（深探针真调用才转正）、Skill 入库状态机、AI 提议队列、run 生命周期与轨迹、CLI 与工作台 MCP server。逆向垂直已真连转正：REA（288 工具）、frida-mcp（13）、r2mcp（33）、jadx-ai-mcp（34）、GhidraMCP（30）、ReVa（86）；IDA 系无正版保持 trial。手册库：逆向 19 本 + 无敌/RAR 逐本审计 54 本安全蒸馏入库、28 本脚本/破解类隔离不可路由。分节加载+token 预算（`skill <id> --budget N`）、`doctor` 自检、路由解释 dropped/budget、requires 核对、低置信停问、证据信封（coverage/limitations）、Skill 安全扫描门+隔离人工复核（`quarantine`/`review-skill`）、显式 `no_match`、确定性护栏、故障注入回归（`fault-test` 18/18）、registry 分发（`registry-export/install/uninstall/list`，装入落 trial/pending_review、pin 校验、降级拒绝）、run scope 冻结哈希（deny-by-default，扩宽只有人 `intervene expand-scope`）、阶段门（spec->plan->execute->verify，complete 须过 verify）、STALE/NOT CHECKED 新鲜度（doctor check_status、route freshness）、加载表省 Token 账（load_table/saved）、意图 schema 层（category+args 校验）、run 断点续跑（checkpoint-export/resume，恢复人类专属）、provenance 硬门（无出处不能批准路由）、proof_level 0-3（断言不刷组合成功率）+ doctor baseline 差分、每日同类多源报告（similar-report，无引用 dropped）、多进程同库 WAL+busy_timeout、backup/verify-db/restore（人类专属，拒绝覆盖、restore 先快照）、链式调用入口（CLI `chain`+MCP `chain_call`，造假服务器/权限拦截）、回放验证（`replay`：73 本/240 触发 top1 229 top3 236，两本重复通用手册 miss 已点名）已落地，工作台 MCP 24 工具。WASM/私有协议/移动数据层三类自有样例真任务已跑，`eval-reverse` 10/10，`cargo test` 26+1（本地；新代码未推仓，CI 待推后验证）。证据见 `docs/probe-evidence-2026-12-28.md`、`docs/audit-tasks-evidence-2026-12-28.md`、`docs/wudi-pack-audit-2026-12-28.md`。桌面壳骨架就绪，三平台构建由 CI 验证。

路线图：真实工具链垂直验证 → 手册格式开放与多场景 → 手册分享/可信注册表 → 三维视图 → 副经理统一队列。

## 许可证

MIT。选 MIT 是为了让手册生态与宿主接入零摩擦：内核可自由嵌入、二次开发与商用，资产（你的手册库）始终在你本地。
