# Contributing to cognium-dev

`cognium-dev` is deprecated: it forwards to `cognium`, the CLI built in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp). Contribute CLI changes there.

This package holds only the forwarder (`forward.mjs`) and the GitHub Action (`action.yml`). For a change to either:

```bash
git clone https://github.com/cogniumhq/cognium-dev.git
cd cognium-dev && npm ci
cd packages/cli && bun test
```

Report bugs in the CLI at [cogniumhq/cognium-mcp/issues](https://github.com/cogniumhq/cognium-mcp/issues), and bugs in the forwarder or the Action at [cogniumhq/cognium-dev/issues](https://github.com/cogniumhq/cognium-dev/issues).

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
