# CLAUDE.md

Guidance for Claude Code in `packages/cli`.

## What this package is

`cognium-dev` on npm, deprecated. It is a forwarder: `forward.mjs` finds the installed `cognium` 5, runs it with the same arguments (`list-passes` becomes `passes`), prints one stderr line naming `npm i -g cognium` (`COGNIUM_DEV_NO_NOTICE=1` silences it) and exits with `cognium`'s exit code. `action.yml` is the GitHub Action at the old `uses:` path; it installs and runs `cognium`.

The CLI itself is `cognium`, built in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp) `packages/cli`. CLI features and fixes go there, not here. The old CLI source was removed from this package (one-CLI plan, T-OC5.3).

## Files

- `forward.mjs` — the forwarder (plain ESM, no build step)
- `action.yml` — the GitHub Action
- `tests/forward.test.ts` — forwarder tests (`bun test`)
- `README.md`, `CHANGELOG.md`, `RELEASE.md`, `LICENSE`

## Guardrails

- **Pillar I boundary — zero LLM (CRITICAL).** No `--llm-*` flags, no `llm*` option names and no "LLM" language in this package, its help text or its CHANGELOG.
- The package ships only `forward.mjs`, `action.yml`, `README.md` and `LICENSE` (`files` in `package.json`). Its one dependency is `cognium`.
