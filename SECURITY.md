# Security Policy

## Model

Glovebox is a local-first observation and selection layer. Its security
posture rests on a few hard rules:

- **AI proposes, the user approves.** Agents connected through the
  workbench MCP server can propose adding MCP servers and submit skill
  drafts. They cannot ingest anything themselves. Adding an MCP server
  means introducing executable code plus permissions, so the approval
  key stays with the user.
- **Ingestion is a pipeline, not a folder.** MCP servers are probed
  (tool list snapshot hash, risk classification, trial runs) before
  entering trial status. Skills pass format checks, injection-pattern
  scans, dedupe, replay validation, and human review.
- **Permissions only shrink** along chained MCP calls, depth is capped,
  and every hop is recorded as evidence.
- **Secrets stay references.** The registry stores commands and URLs,
  not plaintext credentials. Pass secrets through your MCP server's own
  environment or secret store.

## Known limits in v0.1

- The injection scan is pattern-based static analysis. Passing it is not
  a guarantee of safety; review manuals before approving them.
- The snapshot hash (FNV-1a) detects change, it does not prove origin.
  Signed registry entries are on the roadmap.
- Only stdio MCP probing is implemented; HTTP probing is not yet.

## Reporting

Please open a GitHub issue for security problems that are safe to
discuss publicly. For anything sensitive, contact the maintainer
through GitHub first and avoid posting exploit details in public.

## Command safety gate (2026-12-30)

Registration, proposal approval and registry install refuse
commands carrying plaintext secrets (`--api-key <value>`,
`KEY=value`, URL userinfo/query) or floating fetch-exec pins
(`pkg@latest`, `git+...@main`). Bare unpinned fetch-exec packages
(`npx pkg`) still register for catalog compatibility but are
doctor-listed as unpinned until pinned. Registry export redacts
secret argument values from legacy entries. The check is
pattern-based; obfuscated secrets evade it.
