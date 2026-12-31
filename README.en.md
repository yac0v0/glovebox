# 🧤 Glovebox

[中文](README.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

> A pane of glass into the cleanroom, with working gloves built in.
> The AI works inside; you observe, choose, and audit from outside.

Glovebox is an **MCP-native skill library plus a visual workbench**. You give a task to an AI in any host agent (DSH, Claude Code, Codex, ZCode, ...); the AI executes through the workbench's MCP server while you watch, in real time, which MCP servers it calls and which built-in skills each one uses. You can intervene through predefined choices. Successful experience becomes a manual in the library after your approval, so the library grows thicker with use.

The workbench itself neither thinks nor executes: the brain belongs to the host agent, the hands to toolchain MCP servers. Glovebox owns the dispatch desk and the manual library in between.

## Why

Skills and MCP are two separate ecosystems stitched together by model improvisation: skills are not invoked unless reminded, quality varies, combinations are invented on the spot, execution is a black box, and experience is never retained. Existing routers only hand the manual to the agent. Glovebox does the rest: **binding, priority, failure rerouting, audit-gated ingestion, and experience sedimentation**.

## Core mechanics

- **Keyword and tag routing**: task keywords wake manuals; MCP servers auto-route into the skill library by domain/capability/priority tags. Table lookup, not agent memory.
- **Three-tier selection**: ① bound skills first → ② same-tag match → ③ adjacent-tag exploration (e.g. reverse engineering fails, a penetration manual scouts a new path) → ④ generic fallback.
- **Diversity binding**: the same manual can be the priority skill inside several MCP servers at once. Bindings are many-to-many; priority is a property of the combination, and each combination's success rate is tracked separately.
- **MCP priority scoring**: hard filtering (capability, manual, permission), then scoring on combination success rate, cost, and queue. Ranking and reasons are fully visible; you can reorder or pin.
- **Selection mode switch**: AI chooses autonomously by default; switch to user selection when you want the final say. High-risk actions always need confirmation; experience ingestion always needs your approval.
- **Ingestion pipeline**: MCP servers enter via probe checks (tool snapshot hash, risk classification, trial runs); skills enter via format checks, security scans, dedupe, replay validation, and human review. **AI may propose adding an MCP, never add one itself.**
- **Chained calls with a trace**: MCP calling MCP calling MCP, depth capped at three, permissions only shrink, every hop visible on the glass.

## Architecture

Compatibility and lightness first:

| Layer | Choice | Why |
| --- | --- | --- |
| Kernel | Rust (`glovebox-core`) | Registry, routing, ingestion state machines, decoupled from the shell |
| Storage | SQLite (bundled) | Single file, zero ops, local and portable assets |
| Desktop shell | Tauri 2 | System WebView, no bundled Chromium, small footprint |
| Frontend | Vanilla web, zero build | No framework weight, previewable in any browser |
| Interfaces | Workbench MCP server (stdio) + CLI | Host-agnostic, any agent can connect |

The CLI binary is about 2.7 MB (release, stripped).

## Quick start

```bash
cargo build --release -p glovebox
./target/release/glovebox --db glovebox.db seed
./target/release/glovebox --db glovebox.db route "reverse SampleApp.exe and find the license check"
./target/release/glovebox --db glovebox.db list
```

Connect a host agent over MCP stdio:

```json
{
  "mcpServers": {
    "glovebox": {
      "command": "glovebox",
      "args": ["--db", "/path/to/glovebox.db", "mcp"]
    }
  }
}
```

Workbench MCP tools (24): `route_task`, `start_run`, `report_checkpoint`, `fail_and_reroute`, `complete_run`, `run_trajectory`, `report_outcome`, `submit_skill_draft`, `propose_add_mcp`, `list_library`, `load_skill`, `doctor`, `guardrail_check`, `fault_injection`, `advance_stage`, `list_registry`, `classify_intent`, `export_checkpoint`, `chain_call`, `replay_skills`, `similar_report`, `gateway_search`, `gateway_inspect`, `gateway_call`. Intervention, backup/restore and registry install are human-only (CLI/workbench).

Desktop shell: `cd src-tauri && cargo build --release`. Frontend preview: open `frontend/index.html` in a browser (sample data).

## Status

v0.1 kernel: registry, three-tier tag routing, combination success rates, stdio+HTTP deep probing (promotion only after a real call), skill ingestion state machine with provenance hard gate, AI proposal queue, run lifecycle with frozen scope/stage gates/checkpoint resume, section loading with token accounting, intent schema, proof levels, registry distribution, replay validation, chain calls (depth<=3, permissions only shrink, traced), multi-process WAL storage with human-only backup/verify/restore, CLI and 24-tool workbench MCP server. Reverse vertical probed live (REA/frida/r2mcp/jadx/GhidraMCP/ReVa); IDA stays trial without a licensed install. `cargo test` 26+1 and fault injection 18/18 locally; see docs/round9-evidence-2026-12-29.md. Desktop shell skeleton is in place; a real Tauri window is not yet verified on the dev machine (missing gdk/webkit).

## License

MIT, so the manual ecosystem and host integration stay frictionless. Your library always stays on your machine.
