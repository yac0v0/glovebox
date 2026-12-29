# Round8 evidence 2026-12-29

剩余六项（推广除外）：加载表省 Token 账、意图 schema 层、run 断点续跑、
provenance 硬门、proof_level、每日同类多源升级。真 Tauri/IDA 能做则做、
不能如实标注（见末尾）。

## Implemented

### 1. 加载表 + 省 Token 账（学 diagram-design 渐进披露）
- `SkillLoad` 新增 `load_table`（每节 heading/est_tokens/decision
  loaded|omitted|truncated/reason intro-always|query-hit|budget-fill|
  over-budget）、`saved_tokens`、`saved_pct`（相对整本加载省了多少）。
- `route` 结果新增 `top_load_account`：首选手册的 what-loads-when 表 +
  used/total/saved 账，玻璃上直接看实际加载了哪些节、省了多少。
- 实测抓到的真问题：query 命中节超预算曾被整节丢弃（budget 120 只用
  3 token），已修为截断填满剩余预算。

### 2. 意图 schema 层（学 XingChen Intent category+args）
- `classify_intent` 确定性分类（无 LLM）：固定 category 枚举
  （reverse_apk/reverse_binary/protocol_analysis/firmware_audit/
  dynamic_hook/data_layer_audit/pentest_recon/generic_audit/unknown）、
  args 白名单键（target_type/tool_named/artifact_ext/focus）、
  `validate_intent` 拒绝枚举外类别与白名单外键。
- 路由先跑意图层：只有校验通过的非 unknown 意图可唤醒标签；
  unknown 不发明匹配（牛肉面仍 no_match）。route 结果带 `intent`。
- CLI `intent <task>`，MCP `classify_intent`。

### 3. run 断点续跑（学 Ghost-Downloader 状态序列化）
- `checkpoint-export <run-id> [file]`：run 全状态（组合/tried/阶段门/
  冻结 scope/事件/chain）一份带 checksum 的 JSON。
- `checkpoint-resume <file>`（人类手套专属，Agent 无此 MCP 工具）：
  checksum/scope hash 篡改拒绝 fail-closed；组合不在本注册表显式报错
  不静默重映射；恢复落 paused 等人 continue，tried/stage/scope/轨迹保留。
- MCP 只给只读 `export_checkpoint`。

### 4. provenance 硬门（学 Claude-BugHunter 出处纪律 + 7 问门）
- 手册新增 `provenance` 字段（frontmatter `provenance:`/`source_url:`/
  `reference:`），DB 迁移补列，registry 分发携带。
- 入库检查：无 provenance = problem，停 draft；`approve_skill` 硬拒绝
  无出处手册。目录种子（逆向 19 本/无敌 54+28）带审计出处，re-seed
  给旧库补齐。
- 存量可路由无出处手册：route 候选 `provenance_status=missing` 且 -8，
  doctor `provenance_missing` 列明 + Remediation。

### 5. proof_level（学 RedClaw PoE 0-3）+ baseline 差分
- 证据信封新增 `proof_level`/`proof_label`：0 assertion（路由排名）、
  1 checked（扫描/doctor/探针表）、2 executed（轨迹/故障/真跑）、
  3 proven（组合 ≥8 次真实运行且成功率 ≥80%）。
- 候选带组合 `proof_level`；`record_outcome_proof`：proof<2 只存证据
  不动组合成功率（断言不能刷排名），evidence 表落 proof_level。
- doctor baseline：`doctor --save-baseline <file>` /
  `doctor --baseline <file>` 输出 fixed/new/still_present（指纹去数字，
  「61 天/62 天」同一发现）。

### 6. 每日同类多源升级（学 last30days）
- `similar-sources` 列 7 个发现源（search/trending/releases/issues/
  awesome-list/mcp-registry/web）；宿主并行采集，内核保持离线。
- `similar-report <observations.json> [--md]`：多源同仓合并、真实信号
  排序（log stars + 新近度 + 多源印证）、无引用 URL 的行显式 dropped、
  每条结论带引用。MCP `similar_report`。手册 `docs/similar-check.md`。

## Social-practice verification (real runs, mock not counted)
- cargo test --workspace：25 core + 1 cli 全过（新增
  `round8_load_intent_checkpoint_provenance_proof_similar`；两处旧测试
  补 provenance 前置条件——硬门生效的预期行为变更）。
- fault-test 15/15（新增 intent_load_provenance_proof、
  checkpoint_resume_cross_store、baseline_diff、
  similar_multisource_ranked_cited）；eval-reverse top1/top3 10/10。
- Release CLI fresh DB 真跑：seed-reverse + seed-wudi（9 MCP/101 手册）；
  intent「安卓 apk 逆向 jadx」-> reverse_apk conf 0.90 args
  tool_named=jadx/artifact_ext=apk，牛肉面 -> unknown；
  route top jadx×安卓 APK、envelope proof 0 assertion、候选
  provenance cited。
- 大手册真跑（823 token 正文）：budget 120 + query 校验分支 ->
  used 119/120、saved 704（85.5%），load_table：intro loaded、
  入口 omitted、校验分支 truncated(query 命中)、失败预案 omitted。
- provenance 真跑：无出处手册 ingest 停 draft、approve exit=1；
  有出处大手册 pending_review -> approve trial。
- checkpoint 跨库真跑：a.db run -> stage plan -> checkpoint ->
  export -> b.db（fresh seed）resume 落 paused/stage=plan/tried 保留 ->
  intervene continue running；篡改 stage 的 checkpoint resume exit=1
  checksum mismatch。
- baseline 真跑：save 15 findings -> 自比 fixed 0/new 0/still 15；
  doctor check_status=not_checked、provenance_missing=0、
  counts_verified=true。
- similar 真跑：6 条真实观察（superpowers/awesome-list/frida-mobile/
  rule-mcp/phantomskill + 1 条无引用）-> 5 条排序带引用、无引用 dropped。
- MCP stdio 真调：19 工具（新增 classify_intent/export_checkpoint/
  similar_report；无 resume/install 工具），三工具真返回，
  route_task 带 intent+proof+load account。

## Not claimed
- 意图分类是确定性词表规则，不是模型理解；改写说法可能落 unknown，
  unknown 时路由退回标签匹配 + no_match 纪律，不冒充理解。
- checkpoint checksum/scope hash 是 FNV-1a 变更检测，不是签名；
  跨注册表 resume 要求同 id 组合存在（同种子库），不做名称重映射。
- proof_level 3 只认组合运行计数，未接 canary sink 实证。
- similar 观察是宿主采集的公开数据，同类项目未安装未执行；
  信号分排注意力不排质量。
- 真 Tauri 窗口仍未实测：本机 `cargo check src-tauri` 因缺
  gdk-3.0/webkit2gtk-4.1 系统库失败（pkg-config 无 gdk-3.0.pc），
  桌面真数据靠 CI/装机验证，不宣称桌面可用。
- IDA 仍 trial：本机无 IDA 二进制/正版环境，未探针不宣称可用，
  目录两条 IDA 入口保持 trial + NOT CHECKED。
- 推广未做（等用户点头）。
