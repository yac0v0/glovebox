# 学 Astral-Router 路由深度 + agentkit-mcp 网关（2026-12-31）

来源：每日同类检查 2026-12-31，用户拍板学这两项。只学机制，不搬代码。

## 路由深度分级（Astral-Router smart tiered routing depth）

- `route_with_depth(task, threshold, limit, depth)`，MCP `route_task.depth`、CLI `route --depth`。
- light 快路径：只 tier1-2、默认 top3（上限 5）、reasons 截 3、dropped 列表与 top_load_account 省略，简单任务少烧 Token；light 无 tier1-2 命中时 no_match 明说升级 standard/full，不拿 tier4 兜底冒充。
- standard：原行为不变（默认，top12）。
- full：默认 top50、dropped 全量（200）。
- auto：≤40 字无复杂标记→light；>120 字或 ≥2 复杂标记→full；其余 standard。结果带 `depth`/`depth_reason`。

## MCP-over-MCP 元工具网关（agentkit-mcp）

- 新增 MCP 工具 `gateway_search / gateway_inspect / gateway_call`（共 24 工具）。
- search：跨可路由 MCP 搜已探针工具，紧凑命中（mcp/tool/risk/120 字描述/policy），上游 schema 不全量暴露。
- inspect：单工具全描述 + policy 预判；未探针工具直接 deny。
- call：逐调用 policy——MCP 可路由、工具必须已探针、read 放行、write 需 confirm、destructive 需 confirm+reason、参数过 guardrail；每次决策审计（gateway_call / _denied / _error）；被拒不触达上游。
- 执行为无状态单次连接（spawn/connect→initialize→tools/call，复用探针通道，stdio+http）。

## 真测

- `cargo test --workspace` 全过，core 31（新增 route_depth_light_standard_full_auto、gateway_search_inspect_call_policy）。
- 网关真上游：tiny Python MCP server，read 真执行回 `did:get_thing`，write 无 confirm 被拒、有 confirm 执行，destructive 无 reason 被拒、有 reason 执行，未探针工具 deny 不执行。
- 真 MCP stdio 往返（新鲜 seed 库）：initialize、tools/list 24 工具含 gateway 三件、route light 3 候选 dropped 0、auto 判 light、gateway_search decompile 命中 2、inspect read/allow、call 未探针 deny。CLI `route --depth light` 同结果。

## 未验/边界

- 网关无持久上游会话（每调用重连），长任务断线续跑未学；上游 inputSchema 未存库，inspect 给的是探针描述而非完整 schema。
- auto 深度是词表/长度规则，非模型判断；light 滤掉 tier3 探路，简单任务误判时靠 no_match 升级提示兜底。
- 未对真实第三方 MCP（jadx/Ghidra 等）做网关真调用，只验自有 tiny 上游。
