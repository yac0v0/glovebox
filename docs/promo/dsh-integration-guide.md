# DSH 用户接入指南（备好未外发）

> 状态：推广材料，尚未发布。Glovebox 侧命令与工具名以仓库 README 为准
> （2026-12-28）；DSH 侧的 MCP 配置入口位置随版本变化，本文只给标准
> MCP stdio 配置块，粘贴位置以你所用 DSH 版本的 MCP 设置为准。

---

# 在 DSH 里接 Glovebox：让 DeepSeek 干活，你在玻璃外看

场景：你在 DSH 里给 DeepSeek 下一个逆向/审计任务。接上 Glovebox 后，AI 不再自己即兴挑工具，而是先经工作台路由到「哪个 MCP × 哪本手册」的组合，执行过程留痕，高风险动作暂停等你确认，失败自动换路。

## 1. 构建并初始化手册库

```bash
cargo build --release -p glovebox
./target/release/glovebox --db /path/to/glovebox.db seed-reverse
./target/release/glovebox --db /path/to/glovebox.db list
```

`seed-reverse` 写入逆向目录：9 个 MCP（trial 入库，未探针不宣称可用）+ 19 本手册多对多绑定。先用 CLI 验证路由：

```bash
./target/release/glovebox --db /path/to/glovebox.db route "逆向分析自有二进制的校验逻辑做安全审计"
```

## 2. 把工作台 MCP 注册进 DSH

在 DSH 的 MCP 配置中加入（标准 stdio 形式，把路径换成你的实际路径）：

```json
{
  "mcpServers": {
    "glovebox": {
      "command": "/path/to/glovebox",
      "args": ["--db", "/path/to/glovebox.db", "mcp"]
    }
  }
}
```

重启/刷新 DSH 的 MCP 连接后，AI 应能看到工作台的 10 个工具：
`route_task`、`start_run`、`report_checkpoint`、`fail_and_reroute`、
`complete_run`、`run_trajectory`、`report_outcome`、`submit_skill_draft`、
`propose_add_mcp`、`list_library`。

注意：干预（intervene：继续/换组合/中止）**不在** MCP 工具表里——它只在 CLI/工作台，由你本人操作，Agent 不能自批。

## 3. 探针转正你要用的工具链 MCP

目录里的 MCP 默认 trial。装好对应工具后逐个探针，深探针真调用只读工具，通了才转正：

```bash
./target/release/glovebox --db /path/to/glovebox.db probe <mcp-id> --deep <只读工具>
```

已实测转正的（2026-12-28 证据）：REA（288 工具）、jadx-ai-mcp（34）、
GhidraMCP（30）、frida-mcp（13）、radare2-mcp/r2mcp 1.9.0（32–33）。
jadx/Ghidra 是桥式 MCP，宿主 GUI 必须先起来后端才监听；另外注意
jadx 插件实际绑全网卡 8650 端口且无鉴权，用完关 GUI。
其余目录项仍是 trial，不要指望它们能跑任务。

## 4. 在 DSH 里下任务的推荐说法

把流程要求写进任务本身，例如：

> 审计我自有样例的校验逻辑。先调用 glovebox 的 route_task 路由，
> 按首选组合 start_run；每完成一步 report_checkpoint；
> 遇到高风险动作（写文件、hook 进程、改二进制）先停下等我确认；
> 组合失败就 fail_and_reroute 换路，不要重试已试组合；
> 完成后 complete_run 并把 run_trajectory 给我。

AI 自主选择是默认模式；想自己拍板组合时，先在 CLI 看 `route` 结果，
指定组合再让它 start_run。

## 5. 你在玻璃外能做什么

```bash
./target/release/glovebox --db /path/to/glovebox.db trajectory <run-id>
./target/release/glovebox --db /path/to/glovebox.db intervene <run-id> <continue|switch|abort>
./target/release/glovebox --db /path/to/glovebox.db proposals
./target/release/glovebox --db /path/to/glovebox.db approve-proposal <id>
```

- 高风险 checkpoint 会让 run 自动 paused，你 intervene 后才继续。
- AI 提议的新 MCP 只进 proposals 队列，你 approve 后还要过探针才转正。
- AI 提交的手册草稿（submit_skill_draft）同样要过审核才入库，经验沉淀永远由你确认。

## 常见问题

- **AI 说看不到 glovebox 工具**：检查 DSH 的 MCP 配置路径与 `--db` 路径是否为绝对路径，刷新 MCP 连接；先在终端手动跑一次上面的 `route` 命令确认二进制和库都正常。
- **路由首选了 trial 的 MCP**：未探针的 MCP 评分会被压低但仍可能出现在候选里；把你要用的工具链先探针转正，或在任务里点名 MCP（点名有加分）。
- **jadx/Ghidra 深探针失败**：宿主 GUI 没起或插件没监听，这是深探针在正常拦截，不是故障；起好 GUI 后重探。
- **数据在哪**：全在本地 SQLite 单文件里，可备份可迁移；Glovebox 本身不联网思考，模型调用走 DSH。
