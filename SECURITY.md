# Security Policy & Coordinated Vulnerability Disclosure (`meter-scan`)

## 1. Reporting a Vulnerability in `meter-scan`

If you discover a security vulnerability in `meter-scan` (passive scope analysis bypasses, SSRF/redirect handling in `meter scan`, MCP JSON-Schema cycle/pointer resolution in `meter mcp-lint`, or HTML report escaping in `meter matrix`), please **do not open a public GitHub issue**.

- **Preferred channel:** GitHub [Private Vulnerability Reporting](https://github.com/mrAndreyIsachenko/meter-scan/security/advisories/new) on this repository.
- **Direct contact:** [`andrey.isachenko@tenet-lab.org`](mailto:andrey.isachenko@tenet-lab.org)
- **Response SLA:** Initial triage acknowledgement within **48 hours**; verified remediation patch and advisory timeline within **7 days**.

Supported versions receiving security updates: `meter-scan >= 0.4.0` (`main` branch and latest PyPI release).

## 2. Passive Audit Guarantee

- `meter scope` operates strictly passively on local repositories, catalog manifests, or public GitHub repository metadata APIs and refuses direct HTTP probing of third-party vendor targets.
- `meter mcp-lint` performs pure static JSON-Schema validation without executing target MCP servers.
