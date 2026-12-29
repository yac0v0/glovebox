# Daily similar-project check (multi-source upgrade)

Borrowed: last30days multi-source research. One search is not a
check. The host/cron collects observations **in parallel** from
every source below, then `glovebox similar-report` ranks them
deterministically. The kernel itself stays offline.

## Sources (collect all, every run)

`glovebox similar-sources` lists them machine-readably:

- `github-search` — skill router / MCP registry / agent workbench / reverse MCP
- `trending` — GitHub Trending daily (real star velocity, not editorial picks)
- `releases` — known peers' releases (unreleased direction leaks here first)
- `issues` — known peers' issues/PRs (their pain points are our gaps)
- `awesome-list` — DiscoverBox/awesome-ai-reverse-engineering and peers
- `mcp-registry` — official MCP Registry new entries
- `web` — web search cross-check (never the sole source for a claim)

## Observation format

JSON array; every row needs a citation URL or it drops loudly:

```json
[{"repo":"owner/name","url":"https://github.com/owner/name",
  "source":"releases","stars":123,"pushed_days_ago":1,
  "note":"what changed","borrow":"what Glovebox could learn"}]
```

## Ranking (real signals only)

`glovebox similar-report observations.json [--md]` merges duplicate
repos across sources and scores: log(stars) + recency
(≤2d/≤7d/≤30d) + multi-source corroboration. Uncited rows are
listed under "Dropped uncited", never silently kept. Score ranks
attention, not quality; peers are read as public data, never
installed or executed for this check.

## Report discipline

- Only substantive change is reported to the user, with addresses
  and a borrow/gap list; no change = no disturbance.
- Every claim carries its citation URL.
- Baseline for the day lives in the goal workspace hidden files;
  diff against yesterday before claiming "new".
