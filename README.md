# meter-scan — Lighthouse & CI Deploy Gate for the Agent-Facing Web

[![CI](https://github.com/mrAndreyIsachenko/meter-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/meter-scan/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/meter-scan.svg)](https://pypi.org/project/meter-scan/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](./pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-success.svg)](./pyproject.toml)

<p align="center">
  <img src="./assets/meter-square.svg" alt="meter-scan Sator Square terminal session" width="100%">
</p>

`meter-scan` (CLI: `meter`) audits any live URL or freshly deployed web service for **AI & Browser-Agent Readiness (`0–100`)** in under a second with **zero third-party dependencies**: `robots.txt` AI crawler rules, `GET` vs `HEAD` crawler parity, `/llms.txt` & `/sitemap.xml` link integrity, `JSON-LD` / `canonical` structured metadata, HTML token-efficiency ratio, accessible form control labeling, and accidentally exposed internal endpoints.

---

## 10-Second Quickstart (`0` Dependencies)

```bash
# Audit any site or documentation portal
uvx --from meter-scan meter scan https://foundry.tenet-lab.org

# Static MCP tool & JSON-Schema crash linter (cyclic $ref stack-overflow + broken inputSchema)
uvx --from meter-scan meter mcp-lint tools.json --strict

# 100% passive disclosure scope & ROI scorer (SECURITY.md, RFC 9116 security.txt, GitHub PVR, SPDX, $0-fee)
uvx --from meter-scan meter scope mrAndreyIsachenko/tenet-lab --require-pvr --require-permissive-spdx

# Strict CI / post-deploy gate (HEAD parity + discovery link verification + hidden /api/docs check)
uvx --from meter-scan meter scan https://foundry.tenet-lab.org \
  --check-deploy \
  --deny-exposed /api/docs \
  --deny-exposed /.env
```

```text
meter-scan — https://foundry.tenet-lab.org (HTTP 200 · 214.6 ms)

  Overall Readiness    100/100  ████████████████████
  Bot Access           100/100  ████████████████████
  Agent Discovery      100/100  ████████████████████
  Semantic DOM         100/100  ████████████████████
  Control Labeling     100/100  ████████████████████
```

---

## What `meter` Audits (`v0.3.0`)

1. **Bot Access (`25%`) & `HTTP HEAD` Parity (`meter scan --check-head`):** Checks `robots.txt` rules across `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `Applebot-Extended`, and `CCBot`, and catches ASGI/reverse-proxy routes returning `405` on `HEAD` while `GET` returns `200`.
2. **Agent Discovery (`20%`) & Link Integrity (`meter scan --verify-links`):** Verifies `/llms.txt` and `/sitemap.xml` presence and resolves discovered links to catch dead `404` targets or leaked `localhost` URLs in production indexes.
3. **Semantic DOM & Token Efficiency (`30%`):** Audits `<main>`/`<nav>`/`<article>` landmarks, heading hierarchy, `<link rel="canonical">`, `application/ld+json` (`JSON-LD` syntax validation), client-only empty JS shells, and `token_efficiency_ratio` (`clean_text_chars / html_bytes`).
4. **Control Actionability (`25%`) & Surface Hygiene (`--deny-exposed`, `--min-score`, `--check-deploy`):** Measures labeled interactive controls and fails when sensitive routes (`/api/docs`, `/.env`) return `HTTP 200`.
5. **100% Passive Disclosure Scope & ROI Scorer (`meter scope`):** Zero vendor-server probes — parses `SECURITY.md`, RFC 9116 `security.txt` (`Expires`), GitHub `PVR`, permissive `SPDX` licenses (`SecGym` / Paper B eligibility), `Pay to Submit` fee blocks, and program `endDate`.
6. **Static MCP Tool & JSON-Schema Linter (`meter mcp-lint`):** Catches direct and transitive `$ref` stack-overflow cycles (`mcp/go-sdk#1600`), dangling `#/...` pointers, malformed `list_tools()` / non-object root `inputSchema` crashes (`mcp/python-sdk#4149`), and unconstrained shell/path/SQL parameters.

---

## Companion Ecosystem (`RETEM · EDERE · TENET · EREME · METER`)

```text
R E T E M
E D E R E
T E N E T
E R E M E
M E T E R
```

- **[retem-wire](https://github.com/mrAndreyIsachenko/retem-wire)** (`retem` / `harness`) — **Wire:** zero-dep L7 guard proxy, KV-cache router & FinOps control plane for coding agents.
- **[edere-eval](https://github.com/mrAndreyIsachenko/edere-eval)** (`edere`) — **Verify:** deterministic AST/scope/test-tampering patch verifier & DPO pair harvester.
- **[tenet-lab](https://github.com/mrAndreyIsachenko/tenet-lab)** (`tenet`) — **Weights:** subspace weight surgery, subspace-safe LoRA DPO & GGUF/MLX quantization foundry (`3B–125B`).
- **[ereme-box](https://github.com/mrAndreyIsachenko/ereme-box)** (`ereme`) — **Sandbox:** ephemeral `git worktree` & macOS Seatbelt execution cell.
- **[meter-scan](https://github.com/mrAndreyIsachenko/meter-scan)** (`meter`) — **Web:** Lighthouse-style Agent Web Readiness scanner & post-deploy gate.

## License

[MIT](./LICENSE) © Andrey Isachenko
