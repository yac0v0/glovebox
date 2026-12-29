# Round9 evidence 2026-12-29

剩余完善（推广除外）：查现状发现四处真缺口并补齐，社会实践实测，
本地提交不推仓。

## 查现状发现的缺口（修前实证）

1. **多进程同库无保护**：设计形态是宿主 MCP server + CLI 手套 +
   桌面壳共用一个 SQLite 文件，但 `Store::open` 无 WAL、无
   busy_timeout 设置。实证：外部持写锁时 `run` 5.27s 后
   `database is locked` rc=1（rusqlite 默认 5s）。
2. **chain_call 是死功能**：内核有深度≤3/权限只缩/留痕，README
   也宣称链式调用，但 CLI、MCP、前端全无入口，Agent 根本调不到；
   且内核不校验 from/to 是否真实 MCP、权限词是否合法，玻璃会记假账。
3. **回放验证未做**：架构路线图「回放验证自动化」一直挂着，
   手册自己的触发词能否唤醒自己从未系统测过。
4. **资产无备份/恢复**：手册库是用户资产，doctor 只查行级形状，
   不查文件完整性；无 backup/restore/verify。
   另：MCP server 收到畸形 JSON 静默吞掉（无 -32700）；前端不显示
   intent/proof/加载账/provenance；architecture.md 与英/日/韩
   README 状态停在早期（工具数、未做清单已过期）。

## Implemented

- `Store::open`：WAL + busy_timeout 15s + synchronous=NORMAL +
  foreign_keys=ON。`db_health()`（journal/integrity/FK/页数/大小）
  进 doctor，integrity 非 ok / FK 违规进 problems。
- `backup <file>`（人类专属，无 MCP 工具）：VACUUM INTO 一致性
  备份，拒绝覆盖、拒绝备份到活库自身，写后只读重开校验
  integrity+计数才报成功。`verify-db [file]`。`restore <file>`
  （人类专属）：先验源（integrity+Glovebox 表），当前库先快照
  `<db>.pre-restore-<ts>`，再换文件、清 -wal/-shm、复验计数。
- `chain <run> <from> <to> <read,write>` CLI + MCP `chain_call`
  （21 工具）：校验真实 MCP、非自跳、权限词表 read|write|
  destructive 且非空；原有深度/只缩/scope 冻结校验不变。
- `replay` CLI + MCP `replay_skills`（只读）：每本可路由手册的
  每个触发词当任务真路由，top1/top3 唤醒率 + misses 点名；
  无触发词手册列 untestable，不冒充通过。
- MCP 协议：畸形 JSON 回 -32700 parse error；notifications/*
  与无 id 请求不回响应。
- 前端玻璃：路由时间线显示 intent/no_match/proof/加载账，
  候选行显示 provenance/proof（样本模式无此字段则不显示）。
- 文档：architecture.md 未做清单更新（HTTP 探针/回放/registry
  已落地）；README 工具数与状态更新；英/日/韩 README 状态同步。

## Social-practice verification (real runs, mock not counted)

- `cargo test --workspace`：26 core + 1 cli 全过（新增 round9
  WAL/backup/restore/replay/chain 校验测试）；`fault-test` 18/18
  （新增 replay、chain 造假拦截、backup/restore 三例）；
  `eval-reverse` top1/top3 10/10。
- Release CLI fresh DB：seed-reverse + seed-wudi（9 MCP/101 手册）；
  `verify-db` journal=wal integrity=ok busy=15000；
  `replay` 真跑 73 本可路由手册、240 触发词，top1 229、top3 236。
  **真发现**：两本重复的「通用逆向工程」手册（zzy/外挂包）各 2 个
  触发词 top3 全 miss——重复手册互相挤占，doctor 重复警告与此
  互证；去重是用户决定，未擅自删。
- 真任务（自有样例）：gcc 编译 examples/reverse-task/src/sample.c，
  radare2 6.2.6 真跑 `aaa;afl;izz` 定位 check_license@0x1169、
  main@0x1199、字符串 GB-SAMPLE-2026@0x2004，样例正/误输入
  rc=0/1 核对。Glovebox run 全生命周期：route 选 radare2 组合 →
  chain 9->1 留痕、ghost 目标 rc=1 → stage plan/execute/verify →
  checkpoint → complete，trajectory 事件链完整。
- MCP stdio 真调：21 工具；start_run/chain_call/replay_skills
  真返回；ghost chain isError；畸形 JSON 回 -32700；
  notifications/cancelled 无响应、随后 ping 正常；`backup`
  工具不存在（人类专属边界成立）。
- 并发真跑：外部持写锁时 route 0.03s 返回（WAL 读不阻塞）；
  写者等锁 7.07s 后成功（旧 5s 上限必失败）；16 并行 writer
  全部 rc=0。首轮并发脚本自身 sqlite 跨线程释放 bug 导致锁未放、
  全失败，已修正重跑，不算产品问题，特此记录。
- backup/restore 真跑：backup 9 MCP/101 手册/108 绑定 integrity
  ok；重复 backup rc=1 拒绝覆盖；删光 skills 的 damaged.db
  restore 后计数复原、pre-restore 快照存在；junk 文件 restore
  rc=1 拒绝。

## Not claimed

- WAL 是同机多进程方案；跨机/网络文件系统共享同一 DB 不支持，
  restore 时其他 Glovebox 进程须停（文档已写，程序无法强制）。
- replay 只证触发词能唤醒手册，不证任务质量与真 MCP 执行；
  两本重复通用手册的 miss 未修（等用户决定去重）。
- backup 是时间点副本；restore 整库替换，pre-restore 快照是
  唯一退路。checksum 类机制仍是变更检测非签名（同前轮）。
- 真 Tauri 窗口仍未实测（本机缺 gdk/webkit 系统库，同前轮）；
  前端改动只做了代码级核对，未在真窗口截图验证。
- IDA 仍 trial 未探针；推广未做（等用户点头）。本地提交未推仓，
  CI 未跑新代码，不宣称三平台绿。
