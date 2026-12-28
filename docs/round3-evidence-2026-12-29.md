# 第3轮证据（2026-12-29 凌晨，用户放行整合）

- 整合：origin/main 之上 cherry-pick 推广材料+无敌包审计两提交，重复工作区修改备份 patch 后以远程为准丢弃。
- 分节加载+token 预算：`load_skill_sections` 按 markdown 标题分节、CJK≈1 token/字保守估算、query 命中节优先、超预算单节截断不返空、omitted_headings 摊开。CLI `skill <id> --budget N [query]`，MCP `load_skill`。真跑：skill 1 --budget 60 → used 59/66 truncated。
- doctor：`doctor` 一条命令查注册表计数、孤儿绑定、无触发手册、转正无工具 MCP。CLI+MCP。真跑新库：ok=true，9 MCP/101 手册/73 可路由/28 隔离/108 绑定。
- 路由解释：RouteResult 新增 dropped（不可路由/反触发/已绑定未唤醒及原因）+ top_manual_budget_tokens。真跑安卓任务：top=jadx-ai-mcp+安卓APK逆向，dropped 28，budget 62。
- 全量测试 cargo test --workspace 18/18，eval-reverse top1/top3 10/10。
