# Releasing cognium-dev

`cognium-dev` (now only the forwarder to `cognium`) and `circle-ir` ship as a **synchronized version stream** from this monorepo. There is no per-package release — both packages share one version, one commit, two tags (`circle-ir-vX.Y.Z` and `cognium-dev-vX.Y.Z`), and one workflow.

## Canonical release flow

From the repo root:

```bash
./release.sh patch    # or minor / major
```

`release.sh` handles:

1. Prerequisite check (`bun`, `node`, `npm`, `gh`, npm + GitHub auth)
2. Synchronized version bump for both packages
3. Pinning `circle-ir` in the companion packages (the forwarder depends on `cognium`, not `circle-ir`)
4. Lockfile sync
5. CHANGELOG entry pre-population from git log (opens both for review)
6. `npm run build` + `npm test`
7. Forwarder check (`node --check packages/cli/forward.mjs`, version matches)
8. `npm publish --dry-run` for both packages
9. Commit + two tags (`circle-ir-vX.Y.Z`, `cognium-dev-vX.Y.Z`)
10. Branch + tag push
11. GitHub releases for both tags (notes pulled from each package's CHANGELOG)
12. `npm publish` — **circle-ir first, then cognium-dev**

See [`release.sh`](../../release.sh) for the authoritative implementation.

## Principles enforced

- **Version sync** — Both packages always carry the same version. Do not bump one in isolation; doing so will be caught by the script and require an explicit confirmation.
- **CHANGELOG required** — Each release writes an entry to both `packages/circle-ir/CHANGELOG.md` and `packages/cli/CHANGELOG.md`.
- **No manual npm publish** — Manual publishes bypass the dry-run, tag, and GitHub release steps. Use `release.sh`.

## Troubleshooting

- **`npm whoami` fails** → `npm login`
- **`gh auth status` fails** → `gh auth login`
- **Versions out of sync at script start** → script will warn and offer to continue using `circle-ir`'s version as the source of truth
- **cognium-dev package.json is not at the new version** → the `npm version` step in `packages/cli` failed; the script asserts this and aborts
