# Round7 evidence 2026-12-29

按顺序做 1、2（3 推广除外，等用户点头，未做）：
1. registry 分发（学 CLI-Anything CLI-Hub）+ run scope 冻结哈希扩权重批（学 RedClaw safety spine）
2. 阶段门（学 superpowers）+ STALE/NOT CHECKED（学 app-store-compliance）

## Implemented

### 1a. Registry 分发
- `registry.json` 格式（registry_version=1）：entries（mcp/skill，版本、transport/command/工具表 或 triggers/tags/requires/acceptance/body）+ bindings（按名）+ 每条 content pin。
- CLI（人类手套）：`registry-export [file]` / `registry-install <file>` / `registry-uninstall <mcp|skill> <name>` / `registry-list`。Agent MCP 只多只读 `list_registry`，无安装/卸载工具（AI 只提议、用户入库边界不变）。
- 分发不是批准：装入 MCP 落 trial（探针转正），手册落 pending_review、扫描命中 quarantined（人工批准）。rejected/quarantined/disabled 条目不导出，隔离不随 registry 偷渡。
- 幂等/更新：同名同版同内容 skip；降级拒绝；新版原地更新保绑定与证据，MCP 端点变化或手册正文变化信任回落 trial/pending_review 并清 snapshot 强制复探/复审；卸载 = disabled + 删绑定、保行与证据，重装复活到 trial/pending。
- pin 校验 fail-closed：pin 不符整条拒绝并审计。pin 是 FNV-1a 变更检测、不是签名，报告 envelope 明说。

### 1b. Run scope 冻结
- `start_run` 按路由结果冻结 deny-by-default scope：combos/mcp_ids/skill_ids/max_tier、权限天花板（scoped MCP 工具风险并集）、egress 白名单（scoped http MCP 的 host，空=无出口），scope_json+scope_hash+scope_version 落 runs 表，轨迹留 `scope_frozen` 事件。
- 执行中校验：checkpoint/reroute/complete/chain/advance_stage 先验 hash，篡改即 paused fail-closed 并留 `scope_tamper`。
- reroute 只在冻结组合内走；冻结后新出现的组合是扩宽请求：paused + `scope_widening_needed`，不静默切换。chain 目标 MCP 不在 scope 或权限超天花板直接拦并留 `scope_blocked`。
- 扩宽只有人：CLI `intervene <id> expand-scope`（Agent 无此 MCP 工具）重路由合并新组合、scope_version+1、重冻结哈希、留 `scope_expanded`，再 reroute 到最佳未试组合。

### 2a. 阶段门
- run 生命周期加 stage：spec -> plan -> execute -> verify -> done。`advance_stage`（CLI `stage <id> <plan|execute|verify> <证据注记>` + MCP `advance_stage`）一次一格、注记必填过护栏、跳格拒绝；`complete_run` 必须已在 verify 门，否则报错列明路径；换组合（switch/fail reroute）回 plan 门，旧组合执行证据不带过去。

### 2b. STALE / NOT CHECKED
- mcp_servers/skills 加 updated_at（旧库迁移补列，旧行 0=未知不冒充新鲜；探针/状态变更/安装更新触碰）。
- freshness 三态：not_checked（MCP 未探针 snapshot 空 / 手册待审）、stale（已核实但 >60 天未更新）、fresh。route 候选带 freshness，stale -5 并写 reason，not_checked 明说工具表未核实。
- doctor 加 stale/not_checked 清单、check_status（blocked > not_checked > stale > clear，clear 不等于保证没问题）、counts_verified（自报计数与 SQL 实算对照，不一致即 problem）。

## Social-practice verification (real runs, mock not counted)
- cargo test --workspace：24 core + 1 cli 全过（新增 `registry_distribution_scope_freeze_stage_gates_stale`：28 条往返、幂等 skip 28、pin 篡改拒绝、v2 端点变化 active->trial、降级拒绝、卸载删绑定重装复活、毒手册 quarantined、scope 哈希、阶段门跳格/早 complete 拒绝、verify 后 done）。
- Release CLI fresh DB 真跑：seed-reverse -> registry-export 28 entries/39 bindings -> 新库 registry-install 28 installed/39 bindings/0 rejected -> 重装 0 installed/28 skipped -> registry-list 28（trial/not_checked）-> doctor check_status=not_checked、not_checked=28、counts_verified=true -> registry-uninstall jadx-ai-mcp（disabled，3 绑定删）。
- scope/stage 真跑：run stage=spec、scope_v1、16 combos、permissions [read,write]、egress []；stage 跳 verify exit=1、早 complete exit=1；plan->execute->verify->complete done/done。耗尽 16 组合后 add-mcp 新条目，`intervene expand-scope` 后 running、scope_v2、切到新 MCP、stage 回 plan，轨迹含 scope_frozen/scope_expanded。
- STALE 真跑：active MCP 回拨 updated_at 61 天且有 snapshot 后 doctor stale 列 2 条、route freshness=stale 且 reason 含 -5；未探针时如实 not_checked 不冒充 stale/fresh。
- fault-test 11/11（新增 frozen_scope_widening_needs_human、stage_gates_no_skip_verify_before_done、stale_not_checked_explicit）；eval-reverse top1/top3 10/10。
- MCP stdio 真调：tools/list 16 工具（新增 advance_stage、list_registry；无 registry 安装/卸载、无 expand-scope），list_registry 真返回 28 条。

## Not claimed
- content pin / scope hash 是 FNV-1a 变更检测，不是密码学签名；能发现改动、不能证明来源。签名冻结（Ed25519）未做。
- registry 只做本地文件分发，未做远程 registry 拉取/一键下载安装上游软件本身；装的是登记+手册，MCP 本体仍需用户自备并探针。
- STALE 阈值固定 60 天不可配；updated_at 是登记/探针时间，不等于上游版本新鲜度。
- 阶段门注记是文本证据，内核不验注记真实性；真 Tauri 窗口仍未实测（缺 gdk）；IDA 仍 trial。
- 推广未做（等用户点头）。
