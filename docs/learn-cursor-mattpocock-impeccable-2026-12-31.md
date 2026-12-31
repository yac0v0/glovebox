# 学习落地 2026-12-31：cursor/plugins + mattpocock/skills + impeccable

- cursor/plugins：插件包 manifest + 组件自动发现（rules/skills/agents/commands/hooks/MCP）。
  Glovebox 缺口：registry 有分发但无插件包校验。落地 `validate-plugin <dir>` 只读校验：
  kebab name、version、组件计数、内嵌 mcpServers 走 command_safety 硬门。安装仍走 registry 门。
- mattpocock/skills：user-invoked vs model-invoked 分工。缺口：手册全自动路由。
  落地 Skill.invocation（frontmatter `invocation: user|model|both` 或
  `disable-model-invocation: true`），user 手册路由 dropped 并说明，显式 load 不受影响。
- impeccable：确定性 detector + P0-P3 分级。缺口：入库检查无质量分级。
  落地 lint_skill_quality 进 check_skill warnings（验收/出处 P1、fallback/体量 P2、
  标题/反触发/含糊措辞 P3），模式规则不冒充模型审查。

实测：cargo test --workspace 29+cli 全过（新增 invocation_lint_and_plugin_manifest）；
真 CLI validate-plugin 样例包 valid（skills1/rules1）；真 ingest user 手册 warnings 带 P2/P3，
approve 后 route dropped 明示 user-invoked 不自动路由；真 MCP stdio initialize/tools/list/route_task 往返。
未验：真 cursor 插件包全量兼容、marketplace.json 多插件、前端设计 detector（impeccable 本体是 UI 词表，未搬）。
本地未推仓。
