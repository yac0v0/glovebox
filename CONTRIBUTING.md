# Contributing

Thanks for your interest in Glovebox.

## Ground rules

- The workbench does not think and does not execute. The brain belongs to
  the host agent, the hands to toolchain MCP servers. Contributions that
  turn Glovebox into an agent platform are out of scope.
- AI may propose, never ingest. Any change that lets an agent add MCP
  servers or skills without user approval will be rejected.
- Keep it light: no bundled Chromium, no heavy frontend framework, no
  cloud dependency for the core loop.

## Development

```bash
cargo test --workspace
cargo build --release -p glovebox
./target/release/glovebox --db /tmp/glovebox.db seed
./target/release/glovebox --db /tmp/glovebox.db route "逆向授权校验"
```

The desktop shell lives in `src-tauri/` and is excluded from the root
workspace so kernel tests stay fast and system-library free:

```bash
cd src-tauri && cargo build --release
```

## Manuals (skills)

Example manuals live in `examples/skills/`. A manual needs frontmatter
with `name`, `triggers`, `tags`, `acceptance`, and `fallback`, plus a
body with checkpoints and a failure plan. Manuals without acceptance
criteria do not pass ingestion.

## Pull requests

- One change per PR, with tests for kernel behavior.
- Report real test numbers. Mock or simulated results must be labelled
  as such and do not count as verification.
