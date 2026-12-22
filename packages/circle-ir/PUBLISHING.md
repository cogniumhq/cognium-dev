# Publishing circle-ir

`circle-ir` is **not published independently**. It ships in lock-step with `cognium-dev` as a synchronized version stream via the monorepo's root `release.sh`.

## Canonical release flow

From the repo root:

```bash
./release.sh patch    # or minor / major
```

This bumps both packages to the same new version, builds, tests, dry-run publishes, commits, tags (`circle-ir-vX.Y.Z` **and** `cognium-dev-vX.Y.Z`), pushes, and creates GitHub releases. It does not publish.

Each pushed tag starts the [Release workflow](../../.github/workflows/release.yml). It checks the tag against `package.json`, builds and tests the tagged commit, waits for a maintainer to approve the `release` environment, and publishes with npm provenance through trusted publishing (no npm token). Approve the `circle-ir` run first, then `cognium-dev`.

See [`release.sh`](../../release.sh) and [`packages/cli/RELEASE.md`](../cli/RELEASE.md) for details.

## Why no per-package publish

- The CLI pins `circle-ir` to `^<NEW_VERSION>` matching its own version. Releasing the library independently breaks that invariant.
- Users on `cognium-dev@X.Y.Z` know they get `circle-ir@^X.Y.Z` — zero version-pin ambiguity.
- Single tag stream per release (two tags, same version) keeps GitHub release notes coherent.

## Prerequisites

- `gh auth login` complete (`gh auth status` should succeed)
- Permission to approve deployments to the `release` environment
- No npm login. Publishing happens only in the Release workflow: `publishConfig.provenance` makes a publish from a laptop fail, and each package's npm settings disallow token publishes once trusted publishing is on

## A run failed partway

Fix the cause and re-run the failed jobs of that Release run, or delete the tag and push it again on a fixed commit. A version that reached npm cannot be published again; cut the next patch instead.

Verify post-publish:

```bash
npm view circle-ir version
npm view cognium-dev version
```

## Troubleshooting

- **Publish step returns 403 or 404** → the package's trusted publisher on npmjs.com does not name `cogniumhq/cognium-dev`, `release.yml` and the `release` environment
- **The `cognium-dev` run waits and then fails on "circle-ir@X.Y.Z is not on npm"** → approve the `circle-ir` run first, then re-run the CLI's publish job
- **Version mismatch between packages** → never patch this by republishing one package; cut the next version with `./release.sh patch` instead
