# Route return truncation — evidence (2026-12-29 evening)

Problem found by the full-registry real test earlier today: `route`
returned every ranked combination, burning host-agent context —
the opposite of the few-Token core.

## Before (fresh seeded DB, release binary, same task)

- Task: `安卓 apk 逆向 jadx 看授权逻辑`
- `seed-reverse` + `seed-wudi`, then `route`: **657 candidates,
  553,212 bytes** of JSON, 28 dropped explanations.
- Top: jadx-ai-mcp × 安卓 APK 逆向 (tier 1).

## Fix

- Core ranks everything, returns only the head:
  `DEFAULT_ROUTE_LIMIT = 12` candidates, 12 dropped explanations.
- Explicit totals so truncation is never mistaken for the full
  set: `total_candidates`, `candidates_truncated`, `total_dropped`;
  envelope coverage says "returned X of Y candidates" and the
  limitations name the truncation.
- Explicit wider limits: CLI `route --limit N`, MCP
  `route_task {limit}`; clamped 1..=200.
- A run's frozen scope is built from the returned head (12 combos
  instead of up to ~1000); human `expand_scope` re-routes with
  limit 60 so widening actually widens. Agents still have no
  scope-widening tool.

## After (same fresh seeded DB, rebuilt release binary)

- Default `route`: **12 candidates, 15,547 bytes** (CLI pretty
  JSON), `total_candidates=657`, `candidates_truncated=true`,
  dropped 12/28. Top unchanged: jadx-ai-mcp × 安卓 APK 逆向.
- `route --limit 3`: 3 candidates, 7,486 bytes, same total/top.
- MCP stdio `route_task` default: 12 candidates, 11,586 bytes;
  `limit=2`: 2 candidates, 5,001 bytes. (≈97% smaller than before.)
- `eval-reverse`: top1 10/10, top3 10/10 (fresh DB; the live DB's
  earlier 6/10 reflects its accumulated run stats, not ranking).
- `fault-test`: 18/18.
- `cargo test --workspace`: 27 core + 1 CLI, all pass, including
  new `route_returns_top_head_with_explicit_total`.
- Real run chain on the seeded DB: `run` started (scope 12 combos,
  7 MCPs, 8 skills, tier 1), `fail` rerouted and stayed running.

## Boundaries

- Ranking itself unchanged; only the return head is capped.
- Alternatives beyond the head need an explicit larger limit or
  human scope expansion — by design, and stated in the result.
- Not pushed yet at time of writing; awaiting the user's batch
  push approval. Promotion not done.
