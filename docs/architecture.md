# Glovebox 架构

## 分层

```
用户（产品经理） ──观察/选择/审核──▶ 工作台前端（玻璃 + 手套）
宿主 Agent（DSH/Claude Code/...） ──MCP stdio──▶ 工作台 MCP server
                                                    │
                                              glovebox-core（Rust）
                                       注册表 SQLite · 路由 · 入库状态机
                                                    │
                              工具链 MCP ──▶ 子 MCP ──▶ 子 MCP（深度 ≤3）
```

- **内核与壳解耦**：`glovebox-core` 不依赖 Tauri，CLI、MCP server、桌面壳共用同一内核，可独立测试。
- **桌面壳**：Tauri 2 + 系统 WebView，兼容性好、体积小；前端零构建原生 Web，浏览器可预览。
- **存储**：SQLite 单文件（WAL，宿主 MCP+CLI+桌面多进程同库），手册库、绑定、路由偏好、失败数据全在本地，可迁移；`backup`/`restore`/`verify-db` 人类专属，Agent 无此工具。restore 时其他 Glovebox 进程须停。

## 路由

三梯队固定顺序：① 已绑定 Skill 优先 → ② 同标签自动匹配 → ③ 相邻标签探路 → ④ 通用兜底。
梯队内按组合成功率、MCP 成功率、优先标签、成本、队列打分，理由随结果返回。
同一 Skill 可在多个 MCP 内同时优先（多对多绑定），组合成功率独立统计。

## 入库

- MCP：用户直接添加为主入口，探针拉工具清单、算快照哈希、权限分级后进试用；AI 只能通过 `propose_add_mcp` 提议，用户批准才入库。
- Skill：草稿 → 自动检查（格式/注入扫描/查重）→ 待审核 → 用户批准 → 试用 → 正式。无触发词、标签、验收标准的手册不出草稿箱。

## 未做（路线图）

手册分享签名（registry 分发已落地，签名未做）、三维视图、副经理统一队列。

已落地（Round3-9）：stdio+HTTP 深探针、分节加载+加载表省 Token 账、意图 schema、run scope 冻结+阶段门+断点续跑、provenance 硬门、proof_level、registry 分发、回放验证（`replay`）、链式调用入口（CLI `chain` + MCP `chain_call`，深度≤3/权限只缩/留痕）、多进程同库（WAL+busy_timeout 15s）、backup/verify-db/restore（人类专属）。
