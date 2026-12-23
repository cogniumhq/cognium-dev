# cognium-dev is now cognium

[![npm](https://img.shields.io/npm/v/cognium.svg?label=cognium)](https://www.npmjs.com/package/cognium)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/cogniumhq/cognium-dev/blob/main/LICENSE)

`cognium` is the open-source checking engine behind [Cognium Autonomous Loop](https://cognium.net): deterministic static analysis (SAST) with taint tracking, quality passes and metrics, and SARIF 2.1.0 output, for 8 languages (Java, JavaScript/TypeScript, Python, Go, Rust, Bash, HTML, and C# in preview).

```bash
npm install -g cognium
cognium scan ./src
```

This package is the last `cognium-dev` release. It installs `cognium`, runs it with the same arguments, prints one line on stderr naming the install, and exits with `cognium`'s exit code. Set `COGNIUM_DEV_NO_NOTICE=1` to silence the line. `cognium-dev` is deprecated on npm and receives no further changes.

## Moving to cognium

- The commands are the same: `scan`, `recheck`, `metrics`, `sbom`, `deadcode`, `reach`, `entries`, `depcalls`, `init`, `version`. `list-passes` is now `passes`; this forwarder maps the old name.
- Every command, flag, output field and exit code is mapped in the [migration table](https://github.com/cogniumhq/cognium-mcp/tree/main/packages/cli#migrating-from-cognium-dev-and-cognium-ai). Exit codes in 5.0: `0` no findings at or above `--severity`, `1` findings, `2` usage or config error, `3` analysis incomplete (only with `--fail-on-partial`).
- Docs and source: [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp) (the CLI, beside the MCP server [`@cognium/mcp-server`](https://www.npmjs.com/package/@cognium/mcp-server)); the core library, [`circle-ir`](https://github.com/cogniumhq/cognium-dev/tree/main/packages/circle-ir), stays in this repository.

## GitHub Action

The Action keeps its path, so existing workflows keep working. It now installs and runs `cognium`; the `version` input is the `cognium` version.

```yaml
- name: Run cognium scan
  uses: cogniumhq/cognium-dev/packages/cli@<commit-sha> # cognium-dev-vX.Y.Z
  with:
    path: .
    format: sarif
    output: results.sarif
```

- `version` defaults to the exact `cognium` version released with that Action tag, so pinning the Action also pins the CLI. Pass a version to choose another, or `latest` to take whatever npm serves at run time. The install runs with `--ignore-scripts`.
- `path` defaults to `.`, the repository root. `cognium init` writes `cognium.config.json` there with `include` globs relative to the root, and `cognium` 5.2 matches those globs against the scan path, so scanning a subdirectory such as `./src` with an init-generated config finds no files and exits 2. Before this release the default was `./src`; set `path: ./src` to keep scanning only that directory.

Grant `security-events: write` to the workflow token for the built-in SARIF upload (`upload-sarif: true`, the default).

## License

MIT © [Cognium Labs](https://cognium.net)
