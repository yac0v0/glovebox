# 演示脚本（备好未外发）

> 状态：推广材料，尚未发布。命令与数字以仓库 README / `docs/` 证据为准
> （2026-12-28）。录制前在干净目录彩排一遍；凡是现场跑不通的段落删掉，
> 不要用剪辑冒充跑通。

---

# Glovebox 演示脚本（约 5 分钟）

主线一句话：一块连接无尘车间的玻璃——AI 在里面干活，你在外面观察、选择、审核。
全程只用自有样例做授权审计。

## 0. 开场（30 秒）

画面：工作台前端（`frontend/index.html`，样例数据，口播注明是样例数据）
或 README 首屏。

口播：Skill 和 MCP 现在是两个生态，靠模型即兴缝合：不提醒不调用、执行黑盒、
经验不沉淀。Glovebox 是 MCP 内置 Skill 库加可视化工作台，MIT 全量开源；
脑子借宿主 Agent，手借工具链 MCP，它只占调度台和手册库。

## 1. 路由：查表，不靠自觉（60 秒）

```bash
cargo build --release -p glovebox
./target/release/glovebox --db demo.db seed-reverse
./target/release/glovebox --db demo.db list
./target/release/glovebox --db demo.db route "逆向分析自有二进制的校验逻辑做安全审计"
./target/release/glovebox --db demo.db route "审计自有 WebAssembly 模块的校验逻辑"
```

口播要点：目录 9 个真实逆向 MCP、19 本手册多对多绑定；三梯队——已绑定
优先、同标签匹配、相邻标签探路、通用兜底；排序和理由全摊开。
提一句评测：`eval-reverse` 10 题 top1/top3 都是 10/10，评测台真抓到过
「换说法零候选」的问题并已修复。

## 2. 深探针：假活不许转正（90 秒，核心段）

先展示桥式 MCP 的坑：宿主 GUI 没起时浅探针照样列出工具表，深探针真调用
被拦、留在 trial（用 jadx 或 Ghidra 任一桥演示，录制环境需预装本体）。

```bash
./target/release/glovebox --db demo.db probe <jadx-id> --deep get_all_classes
# 宿主未起：深探针失败，不转正
# 起好 jadx-gui 后重跑：真返回类名，转正 active（34 工具）
```

口播要点：已转正 5 个——REA 288 工具、jadx-ai-mcp 34、GhidraMCP 30、
frida-mcp 13、r2mcp 32–33；其余 4 个仍 trial，不宣称可用。
顺带提 jadx 插件绑全网卡 8650 的发现：探针不只验可用，还验暴露面。

## 3. run 闭环：玻璃外干预（90 秒）

```bash
./target/release/glovebox --db demo.db run "审计自有样例的校验逻辑"
./target/release/glovebox --db demo.db checkpoint <run-id> low "已定位校验函数"
./target/release/glovebox --db demo.db checkpoint <run-id> high "准备 hook 目标进程"
# 高风险 checkpoint 自动 paused
./target/release/glovebox --db demo.db intervene <run-id> switch
./target/release/glovebox --db demo.db trajectory <run-id>
```

口播要点：干预只在 CLI/工作台，不进 MCP 工具表，Agent 不能自批；
失败 `fail_and_reroute` 按梯队换路，已试组合永不重试；
三类自有样例真任务（WASM/私有协议/移动端 WAL）就是这样跑完留痕的。

## 4. 接宿主 Agent（60 秒）

画面：DSH（或其他 Agent）的 MCP 配置粘贴标准 stdio 配置块，
然后在对话里下任务，看 AI 调 `route_task` → `start_run` →
`report_checkpoint`。配置与推荐任务说法见 `dsh-integration-guide.md`。

口播要点：宿主无关，任何支持 MCP 的 Agent 都能接；AI 只能提议添加 MCP，
批准键在你手里；成功经验经你审核才沉淀为手册。

## 5. 收尾（30 秒）

口播：v0.1 内核，桌面壳骨架、三平台 CI 验证；手册分享注册表、三维视图、
副经理队列在路线图。证据文件都在仓库 `docs/`，欢迎复现挑错——
路由选错的案例最值钱。MIT，全量开源，手册库全在你本地。

## 录制检查单

- [ ] 干净目录彩排全程，命令逐字可跑；demo.db 现场新建，不用旧库冒充
- [ ] 前端画面注明样例数据；不把骨架说成成品
- [ ] 数字口播与证据一致：9 MCP / 19 手册 / 5 转正 / eval 10/10 / cargo test 17/17
- [ ] 只用自有样例；不出现任何第三方程序的校验绕过演示
- [ ] 仓库地址发布后再上字幕，未发布前不写死链接
