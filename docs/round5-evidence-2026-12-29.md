# Round5 evidence 2026-12-29

Next stage: requires/tool-list check + low-confidence stop-and-ask switch + real-task expansion. Promotion excluded.

## Implemented
- `check_requires` synonym-aware capability matching against probed/catalog tool names+descriptions. Candidates carry `requires_met`/`requires_missing`; missing capability -6 each (cap -18) with reason; trial MCP met reasons labelled 目录工具表，未探针核实.
- `doctor` warns bound combos whose tool list cannot provide manual requires (按现有工具清单，探针后以实测为准).
- Low-confidence switch: persisted `low_confidence_threshold` (default 0.20, 0=off), CLI `config low-confidence-threshold <0..1|off>`, `route --threshold N`, MCP `route_task.confidence_threshold`. RouteResult `needs_confirmation`+reason; `start_run` creates run `paused` for human continue/switch/abort.

## Social-practice verification (real runs, mock not counted)
- cargo test: 22 core + 1 cli passed (new `requires_check_and_low_confidence_pause`).
- Fresh DB seed-wudi (54 safe / 28 isolated), config default 0.2 -> set 0.99 -> `run 安卓 apk 逆向 jadx` status=paused; set off; `route --threshold 0.99 pe 文件逆向授权校验` needs_confirmation=true, top GhidraMCP×逆向思维内核 conf 0.225 met=[decompile].
- doctor ok=true, 9 MCP / 101 manuals, requires warnings listed per bound combo.
- eval-reverse 10/10 top1/top3.
- MCP stdio real: tools/list 12 tools; route_task wasm with threshold 0.99 needs_confirmation=true.
- New own-sample PE audit `examples/audit-tasks/pe/sample_pe.py`: machine=0x8664 sections=1, plaintext LICENSE string found, defensive finding recorded.

## Not claimed
- Catalog tool lists are partial; requires verdicts refresh after deep probe. IDA still trial. True Tauri window still untested (missing gdk).
