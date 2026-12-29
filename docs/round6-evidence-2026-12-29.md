# Round6 evidence 2026-12-29

同类查缺补漏四项：证据信封、安全扫描门+no_match、确定性护栏、故障注入回归。推广除外。

## Implemented
- **证据信封标准化**（学 frida-mobile-mcp）：`EvidenceEnvelope{evidence_id, kind, coverage, limitations, created_at}` 挂到 route / doctor / skill_load / ingest_check / guardrail / scan / trajectory / fault 报告。limitations 明说未证明什么（排名非执行证明、dropped 数、requires 缺口、截断省略节、模式扫描非安全证明）。
- **Skill 安全扫描门 + 隔离复核**（学 PhantomSkill fail-closed）：`scan_skill_text` 模式扫描注入/外泄/密钥材料/内联凭据赋值（占位符不误报）/脚本执行/破坏/网络拉取。命中即 `quarantined` 状态隔离、不可路由、`approve-skill` 拒绝；只有人经 CLI `quarantine` 列表 + `review-skill <id> approve|reject` 复核（approve 只放行到 pending_review，仍需 approve-skill）。Agent 的 MCP 工具表无复核工具。doctor 报 `skills_quarantined` 并复扫可路由手册。
- **显式 no_match**（学 PhantomSkill）：无 tier 1-3 真实匹配时 `no_match=true, match_status="no_match"`，通用 tier-4 兜底可列出但不冒充命中，`start_run` 建 paused 等人；无候选时报错带 no_match。
- **确定性护栏**（学 rule-mcp）：`guardrail_check(text, context)` 无 LLM 模式规则。task/checkpoint/proposal 拦截注入、外泄、密钥材料、破坏性指令并审计留痕；evidence 上下文允许描述破坏性发现、仍拦密钥/注入。route、report_checkpoint、record_outcome、add_mcp 提议均过护栏。CLI `guardrail <text>`，MCP `guardrail_check`。
- **故障注入回归**（学 AgentCheck）：`run_fault_injection()` 只跑内存种子注册表，8 类故障：MCP 停用排除、手册隔离 fail-closed、no_match、低置信暂停、护栏拦指令不拦证据、链式扩权+深度、失败耗尽不重试、信封齐全。CLI `fault-test`，MCP `fault_injection`（14 工具）。

## Social-practice verification (real runs, mock not counted)
- cargo test --workspace：23 core + 1 cli 全过（新增 `evidence_envelope_scan_quarantine_no_match_guardrail_faults`）。
- Release CLI fresh DB：seed-reverse 9 MCP/19 手册 + seed-wudi 54/28；`eval-reverse` top1/top3 10/10。
- `fault-test` 真跑 8/8（tried=16 unique=16 耗尽不重试等逐项 detail）。
- route 命中：match_status=matched，信封 ev-61d257b0d0f2，coverage 657 candidates，limitations 含 dropped 28；route「牛肉面」no_match=true、needs_confirmation、明说通用兜底不冒充。
- 护栏：注入任务 route exit=1 并报两条违规；`guardrail "rm -rf / everything"` allowed=false。
- 隔离全流程：ingest 毒手册 → status=quarantined、scan=quarantine 两条 findings；`quarantine` 列出；`approve-skill` exit=1 拒绝；`review-skill <id> reject` → rejected。doctor ok，9 MCP/102 手册/73 可路由/29 隔离/0 隔离中/108 绑定，信封齐全，warnings 15（requires 缺口如实列）。
- MCP stdio 真调：tools/list 14 工具（无复核工具）、route_task no_match、guardrail_check 拦截、fault_injection 8/8、doctor 信封，进程正常退出。

## Not claimed
- 扫描/护栏是模式规则，改写意图与混淆载荷查不出；pass 不是安全证明，信封 limitations 已明说。
- 故障注入只在内存种子注册表，未对活 MCP 进程注入故障。
- IDA 仍 trial；真 Tauri 窗口仍未实测（缺 gdk）。
