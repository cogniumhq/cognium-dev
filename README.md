# cognium-dev

**The open-source checking engine behind [Cognium Autonomous Loop](https://cognium.net).**

Deterministic static analysis (SAST) with taint analysis, quality passes and metrics, and SARIF 2.1.0 output, for 8 languages. It runs on your machine, with no network access and no account.

[![npm version](https://img.shields.io/npm/v/cognium.svg)](https://www.npmjs.com/package/cognium)
[![npm version](https://img.shields.io/npm/v/circle-ir.svg)](https://www.npmjs.com/package/circle-ir)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

```bash
npm install -g cognium
cognium scan ./src
```

This repository holds the engine's core library, [`circle-ir`](./packages/circle-ir). You use the engine through two packages: the [`cognium`](https://www.npmjs.com/package/cognium) command-line tool and the [`@cognium/mcp-server`](https://www.npmjs.com/package/@cognium/mcp-server) MCP server, both built in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp). `cognium-dev` 4.x forwards to `cognium` and is deprecated.

Cognium Autonomous Loop is in early access: [join the waitlist at cognium.net](https://cognium.net/#waitlist). The open-source checking engine runs today.

---

## Overview

The checking engine reads source code in 8 languages (Java, JavaScript/TypeScript, Python, Go, Rust, Bash, HTML, and C# in preview) with deterministic taint analysis. It provides:

- **Security passes** — SQL injection, XSS, command injection, path traversal, SSRF, and more
- **Quality passes** — Null dereference, resource leaks, dead code, N+1 queries
- **Software quality metrics** — Cyclomatic complexity, coupling, cohesion, maintainability index
- **SARIF 2.1.0 output** — Native GitHub/GitLab CI integration

Full inventory of passes and metrics: [`packages/circle-ir/docs/PASSES.md`](./packages/circle-ir/docs/PASSES.md).

### Limits

- It is static analysis. It reads source code and does not run it, so it cannot see runtime configuration, deployed infrastructure, or flaws in business logic and authorization that leave no source-to-sink path.
- It does not look up your dependencies against vulnerability databases.
- C#/.NET is in preview. Vue single-file components are read through the HTML and JavaScript/TypeScript pipelines.
- Known issues and accepted limitations: [`docs/KNOWN_ISSUES.md`](./docs/KNOWN_ISSUES.md).

### Benchmark Results

These are **product-mode** results: the published CLI, run on the whole benchmark the way a user runs it, with nothing given to the engine in advance. cognium-dev **4.12.0**:

| Benchmark | Language | TPR | FPR |
|-----------|----------|-----|-----|
| OWASP BenchmarkJava 1.2: all 2,740 cases, scorecard rule | Java | **90.0%** | **3.0%** |
| Juliet Test Suite 1.3: `_01` cases of 9 injection CWEs, method level | Java | **99.4%** (155/156) | **21.9%** |
| SecuriBench Micro: 123 annotated cases | Java | **88.0%** | **6.7%** |
| CWE-Bench-Java: 120 real CVEs, finding inside the fix method | Java | **32.5%** (39/120) | n/a |

Measured with the published CLI (`cognium-dev scan <dir> --format json --category security -l java`). Each rule and the command to reproduce it are in [`bench/README.md`](./bench/README.md#sast-accuracy-benchsast). Juliet runs with the `require-entry-path` gate disabled, because the suite reaches `bad()` only through reflection; `bench/README.md` explains why.

[cogniumhq/sast-benchmarks](https://github.com/cogniumhq/sast-benchmarks) scores the **default configuration** (all categories) of later versions, so its figures differ: for example OWASP BenchmarkJava on 4.17.0 is 92.7% TPR, 19.7% FPR. Each figure there names its engine version, configuration and run.

**Not the same as the figure on cognium.net.** cognium.net shows 107 of 120 on CWE-Bench-Java. That is **research mode**: the run is given the fixed file and the weakness class for each CVE, so it measures locating a known weakness, not finding one. It is not what this CLI does, and it is not comparable with the 39 of 120 above. How research mode works: [cognium.net/proof](https://cognium.net/proof/#evidence).

Not yet re-measured on 4.12.0:

| Benchmark | Language | Score |
|-----------|----------|-------|
| OWASP BenchmarkPython | Python | 81.2% TPR, 14.8% FPR (3.23.3 — over-flagging on safe sinks, [#4](https://github.com/cogniumhq/cognium-dev/issues/4)) |

---

## Data handling: where your code goes

- **`cognium` and `circle-ir` (the open-source engine)**: analysis runs entirely on the machine that runs the CLI or library. Source code is not sent to Cognium or to any third-party service, and the default `scan` path needs no network access.
- **circle-ir-ai (the optional AI module, a separate package)**: `cognium` loads it when it is installed. Its AI-assisted mode is off by default; when you turn it on, it sends code snippets to the model endpoint you configure. Cloud scans run by the hosted Cognium service may clone a repository onto Cognium infrastructure. See the [circle-ir-ai documentation](https://www.npmjs.com/package/circle-ir-ai) for details. `cognium-ai` is deprecated and forwards to `cognium`.
- **Air-gapped use**: run `cognium` without the AI module, or with the module installed and AI-assisted mode left off. Nothing leaves the machine.

## Installation

### CLI (recommended)

```bash
npm install -g cognium
```

Upgrading from `cognium-dev`: the commands are the same (`list-passes` is now `passes`; the old name still works for one release). Every command and flag is mapped in the [migration table](https://github.com/cogniumhq/cognium-mcp/tree/main/packages/cli#migrating-from-cognium-dev-and-cognium-ai).

### Library

```bash
npm install circle-ir
```

---

## Quick Start

### Scan a project

```bash
cognium scan ./src
```

### Scan with specific options

```bash
# Output as SARIF for CI integration
cognium scan ./src --format sarif --output results.sarif

# Filter by severity
cognium scan ./src --severity critical,high

# Filter by category
cognium scan ./src --category security
```

### Generate metrics

```bash
cognium metrics ./src
```

### List available passes

```bash
cognium passes
cognium passes security
```

---

## Supported Languages

| Language | Status | Frameworks |
|----------|--------|------------|
| Java | ✅ Production | Spring, JAX-RS, Servlet API |
| JavaScript | ✅ Production | Express, Fastify, Koa |
| TypeScript | ✅ Production | Express, Fastify, Koa |
| Python | ✅ Production | Flask, Django, FastAPI |
| Go | ✅ Production | net/http, Gin, Echo, Fiber |
| Rust | ✅ Production | Actix-web, Rocket, Axum |
| Bash | ✅ Production | Shell scripts |
| HTML | ✅ Production | Security attributes |
| C#/.NET | 🧪 Preview | ASP.NET Core, ADO.NET (EF Core not yet verified, see [#599](https://github.com/cogniumhq/cognium-dev/issues/599)) |

---

## Packages

| Package | Description | Distribution |
|---------|-------------|--------------|
| [`cognium`](https://github.com/cogniumhq/cognium-mcp/tree/main/packages/cli) | The CLI, built in cogniumhq/cognium-mcp | [![npm](https://img.shields.io/npm/v/cognium.svg)](https://www.npmjs.com/package/cognium) |
| [`cognium-dev`](./packages/cli) | Deprecated: forwards to `cognium`; keeps the GitHub Action's path | [![npm](https://img.shields.io/npm/v/cognium-dev.svg)](https://www.npmjs.com/package/cognium-dev) |
| [`circle-ir`](./packages/circle-ir) | Core SAST library | [![npm](https://img.shields.io/npm/v/circle-ir.svg)](https://www.npmjs.com/package/circle-ir) |

The MCP server and the editor plugin are built on these packages and live in
their own repository, [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp):

| Package | Description | Distribution |
|---------|-------------|--------------|
| [`@cognium/mcp-server`](https://github.com/cogniumhq/cognium-mcp/tree/main/packages/mcp-server) | MCP server (Cursor, Claude Desktop, Claude Code) | [![npm](https://img.shields.io/npm/v/@cognium/mcp-server.svg)](https://www.npmjs.com/package/@cognium/mcp-server) |
| [Cursor / Claude plugin](https://github.com/cogniumhq/cognium-mcp/tree/main/plugins/cognium-dev) | cognium-dev plugin (skills, rules, commands, agent + MCP) | Cursor and Claude Code marketplaces, from that repository |

---

## Cursor / Claude Code plugin

Scan a project from Cursor or Claude Code through the MCP server, then explain findings and propose defensive fixes.

The plugin and its marketplace manifests moved to [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp), next to the server they drive. The plugin's name (`cognium-dev`) and the marketplace name (`cognium`) are unchanged.

- Claude Code: `/plugin marketplace add cogniumhq/cognium-mcp`, then `/plugin install cognium-dev@cognium`
- Cursor: import `https://github.com/cogniumhq/cognium-mcp` as a team marketplace
- Details: [plugin README](https://github.com/cogniumhq/cognium-mcp/tree/main/plugins/cognium-dev)

**If you added this repository as a marketplace, add the new one instead.** The manifests are no longer here, so a marketplace pointing at `cogniumhq/cognium-dev` stops receiving the plugin.

Requires **Node.js ≥ 20.19.0**. No API keys.

---

## Configuration

Create a `cognium.config.json` in your project root:

```json
{
  "severity": ["critical", "high"],
  "categories": ["security", "reliability"],
  "passes": {
    "dependency-fan-out": { "threshold": 30 }
  },
  "disabledPasses": ["todo-in-prod"],
  "exclude": ["**/test/**", "**/vendor/**"]
}
```

---

## CI/CD Integration

### GitHub Actions

```yaml
- name: Run cognium scan
  uses: cogniumhq/cognium-dev/packages/cli@cognium-dev-v4.26.0
  with:
    path: ./src
    format: sarif
    output: results.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

The action's SARIF upload is built in — set `upload-sarif: true` (default) and grant `security-events: write` permission to the workflow token. The action installs `cognium` (set `version` to pin it) and keeps this `uses:` path; pin it to a tag of this repository.

### Pre-commit Hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: cognium
        name: cognium scan
        entry: cognium scan
        language: system
        types: [file]
        pass_filenames: false
```

---

## Library Usage

```typescript
import { initAnalyzer, analyze, analyzeProject } from 'circle-ir';

// Initialize (required once)
await initAnalyzer();

// Analyze a single file
const result = await analyze(code, 'app.java', 'java');
console.log(result.findings);

// Analyze a project (cross-file taint tracking)
const project = await analyzeProject(files);
console.log(project.taint_paths);
```

---

## Documentation

- [Known issues and accepted limitations](./docs/KNOWN_ISSUES.md)

- [CLI Documentation](./packages/cli/README.md)
- [Library Documentation](./packages/circle-ir/README.md)
- [MCP server](https://github.com/cogniumhq/cognium-mcp/tree/main/packages/mcp-server) (in cogniumhq/cognium-mcp)
- [cognium-dev plugin](https://github.com/cogniumhq/cognium-mcp/tree/main/plugins/cognium-dev) (in cogniumhq/cognium-mcp)
- [Analysis Passes](./packages/circle-ir/docs/PASSES.md)
- [Circle-IR Specification](./packages/circle-ir/docs/SPEC.md)
- [Architecture](./packages/circle-ir/docs/ARCHITECTURE.md)

---

## Development

```bash
# Install dependencies
npm install

# Build all packages
npm run build

# Run tests
npm test

# Type check
npm run typecheck
```

---

## License

MIT © [Cognium Labs](https://cognium.net) · Humans decide. Cognium Autonomous Loop modernizes.
