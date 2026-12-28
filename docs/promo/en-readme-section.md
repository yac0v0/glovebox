# English README section (draft, not published)

> Status: promo material, not yet published. Figures as of 2026-12-28, sourced
> from the evidence files in `docs/`. This is a drop-in section for README.en.md
> (e.g. under "Status"); the current README.en.md predates the deep-probe
> promotions and should be refreshed from this text before release.

---

## Verified so far (reverse-engineering vertical)

The first vertical is reverse engineering, exercised only on self-owned
samples for authorized security auditing. Nothing below is claimed beyond
what the evidence files show (`docs/probe-evidence-2026-12-28.md`,
`docs/audit-tasks-evidence-2026-12-28.md`).

- Catalog: 9 real reverse-engineering MCP servers and 19 distilled skill
  manuals, bound many-to-many; every catalog MCP has at least one bound manual.
- **5 MCP servers promoted to `active` by deep probe** (a real read-only
  `tools/call`, not just `tools/list`): REA (288 tools), jadx-ai-mcp
  (34 tools), GhidraMCP (30 tools), frida-mcp (13 tools), and
  radare2-mcp/r2mcp 1.9.0 (32–33 tools, against a source-built radare2 6.2.6,
  opening a self-built ELF).
- The other 4 catalog entries (apktool-mcp-server, ReVa, official IDA MCP,
  ida-pro-mcp) remain `trial` and are not claimed usable; IDA requires a
  licensed copy.
- Why deep probes: bridge-style MCP servers register their tool tables
  statically, so `tools/list` succeeds even when the host application is not
  running. Glovebox therefore separates a shallow probe (initialize +
  tools/list) from a deep probe (an actual read-only call); a failed deep
  probe keeps the server in `trial`. The jadx and Ghidra bridges were first
  held back this way and promoted only after their host applications were
  installed (official packages, SHA-256 verified against the GitHub API
  digests) and the calls really returned.
- Routing eval: `eval-reverse`, 10 tasks, top-1 10/10 and top-3 10/10 on a
  fresh database. `cargo test` 17/17.
- Three self-owned audit tasks run end to end with full run trajectories:
  a WASM module, a private TCP protocol, and a mobile SQLite/WAL data layer.

Known limits, stated plainly: v0.1 kernel; the desktop shell is a skeleton
with three-platform builds verified by CI; promotion of the jadx/Ghidra
bridges proves they are callable when their host GUI is up, not that they
are always-on services. Manual sharing / signed registry, the 3D view, and
the unified deputy queue are roadmap items.

Fully open source under MIT. Your manual library stays on your machine.
