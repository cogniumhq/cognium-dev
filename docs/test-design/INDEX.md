# Test design index

> **2026-11-30:** the `cognium-dev` CLI source and its suites were removed from `packages/cli` (one-CLI plan, T-OC5.3); the CLI is `cognium`, in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp). The `packages/cli` rows and paths below describe those removed suites; the CLI's tests now live in that repository.

| Date | Flow | Layer | Total cases | Automated |
|---|---|---|---|---|
| 2026-11-25 | [recheck-envelope-conformis](./recheck-envelope-conformis.md) | L2 hermetic cross-repo contract | 5 | 5 @ `packages/cli/tests/e2e/recheck-envelope-conformis.test.ts` |
| 2026-11-22 | [project-profile-scan-wire](./project-profile-scan-wire.md) | L2 hermetic CLI | 5 | 5 @ `packages/cli/tests/e2e/project-profile-scan-wire.test.ts` |
| 2026-12-06 | [remedy-verdicts](./remedy-verdicts.md) ([ARCHITECTURE](./ARCHITECTURE.md)) | L2 hermetic verdict framing + cross-repo contract | 5 | 5 @ `packages/code-facts/tests/remedy-verdicts.test.ts` |