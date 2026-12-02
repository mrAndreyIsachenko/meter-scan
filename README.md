# meter-scan — Lighthouse for the Agent-Facing Web

[![CI](https://github.com/mrAndreyIsachenko/meter-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/meter-scan/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/meter-scan.svg)](https://pypi.org/project/meter-scan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Point `meter` at any URL to compute a reproducible **Agent Web Readiness Score (`0–100`)** across AI `robots.txt` policies (`GPTBot`, `ClaudeBot`, `PerplexityBot`), `/llms.txt` & `/sitemap.xml` discovery, semantic HTML landmarks, and accessible interactive control labeling.

```bash
uvx --from meter-scan meter scan https://example.com
```

```text
meter-scan — https://example.com (HTTP 200 · 84.2 ms)

  Overall Readiness     78/100  ████████████████░░░░
  Bot Access           100/100  ████████████████████
  Agent Discovery       45/100  █████████░░░░░░░░░░░
  Semantic DOM          75/100  ███████████████░░░░░
  Control Labeling      85/100  █████████████████░░░
```

Supports `--json` for CI gates and `--report-html report.html` for standalone HTML artifacts.

## Companion Ecosystem (`RETEM · EDERE · TENET · EREME · METER`)

- **[tenet-lab](https://github.com/mrAndreyIsachenko/tenet-lab)** (`tenet`) — Weight surgery & quantization foundry (`3B–125B`)
- **[retem-wire](https://github.com/mrAndreyIsachenko/retem-wire)** (`retem`) — Zero-dep L7 guard proxy & FinOps harness for coding agents
- **[meter-scan](https://github.com/mrAndreyIsachenko/meter-scan)** (`meter`) — Agent readiness scanner for the external web
- **[ereme-box](https://github.com/mrAndreyIsachenko/ereme-box)** (`ereme`) & **[edere-eval](https://github.com/mrAndreyIsachenko/edere-eval)** (`edere`) — Sandbox & patch evaluation primitives

## License

[MIT](./LICENSE) © Andrey Isachenko
