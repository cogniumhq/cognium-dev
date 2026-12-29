# Test design index

> **2026-11-30:** the `cognium-dev` CLI source and its suites were removed from `packages/cli`; the CLI is `cognium`, in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp). The `packages/cli` rows and paths below describe those removed suites; the CLI's tests now live in that repository.

| Date | Flow | Layer | Total cases | Automated |
|---|---|---|---|---|
| 2026-11-22 | [project-profile-scan-wire](./project-profile-scan-wire.md) | L2 hermetic CLI | 5 | 5 @ `packages/cli/tests/e2e/project-profile-scan-wire.test.ts` |
| 2026-12-08 | [dependency-calls-trust](./dependency-calls-trust.md) ([ARCHITECTURE](./ARCHITECTURE.md)) | L2 hermetic code-facts | 5 | 5 @ `packages/code-facts/tests/dependency-calls-trust.test.ts` |
| 2026-12-25 | [pathset-diff-trust](./pathset-diff-trust.md) ([ARCHITECTURE](./ARCHITECTURE.md)) | L2 hermetic code-facts | 5 | 5 @ `packages/code-facts/tests/pathset-diff-trust.test.ts` |
| 2026-12-29 | [pathset-multilang-tamper](./pathset-multilang-tamper.md) ([ARCHITECTURE](./ARCHITECTURE.md)) | L2 hermetic code-facts (multi-language + tamper) | 5 | 3 @ `packages/code-facts/tests/pathset-multilang-tamper.test.ts` (TA-4/TA-5 `it.fails`, defect cognium-dev#2008) |
