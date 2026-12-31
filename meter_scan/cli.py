"""Zero-dependency HTTP & DOM Agent Readiness scanner."""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import Path

from meter_scan.analyzers import MatrixReport, analyze_scope, evaluate_readiness_matrix, lint_mcp_file

AGENT_BOTS = (
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
)


class _DOMInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self._skip_depth = 0
        self.landmarks = 0
        self.headings = 0
        self.links = 0
        self.controls_total = 0
        self.controls_labeled = 0
        self.text_chars = 0
        self.has_canonical = False
        self.has_og_title = False  # unref: ignore[unused-attribute]
        self.json_ld_blocks: list[str] = []
        self._current_control: dict[str, str] | None = None
        self._control_text: list[str] = []
        self._capture_json_ld = False
        self._json_ld_buffer: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "link":
            rel_tokens = attr_map.get("rel", "").lower().split()
            if "canonical" in rel_tokens and attr_map.get("href", "").strip():
                self.has_canonical = True
        if t == "meta":
            key = (attr_map.get("property") or attr_map.get("name") or "").strip().lower()
            if key == "og:title" and attr_map.get("content", "").strip():
                self.has_og_title = True
        if t in ("script", "style", "noscript"):
            self._skip_depth += 1
            if t == "script" and attr_map.get("type", "").strip().lower() == "application/ld+json":
                self._capture_json_ld = True
                self._json_ld_buffer = []
            return
        if t == "title":
            self._in_title = True
        if t in ("main", "nav", "article", "section", "header", "footer") or attr_map.get("role") in (
            "main",
            "navigation",
            "search",
        ):
            self.landmarks += 1
        if t in ("h1", "h2", "h3"):
            self.headings += 1
        if t == "a" and attr_map.get("href"):
            self.links += 1
        if t in ("button", "input", "select", "textarea"):
            input_type = attr_map.get("type", "text").lower()
            if t == "input" and input_type == "hidden":
                return
            self.controls_total += 1
            has_attr_label = bool(
                attr_map.get("aria-label", "").strip()
                or attr_map.get("name", "").strip()
                or attr_map.get("placeholder", "").strip()
                or attr_map.get("title", "").strip()
                or (t == "input" and input_type in ("submit", "button") and attr_map.get("value", "").strip())
            )
            if t == "button":
                self._current_control = {"labeled": "1" if has_attr_label else "0"}
                self._control_text = []
            elif has_attr_label:
                self.controls_labeled += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1
            if t == "script" and self._capture_json_ld:
                self.json_ld_blocks.append("".join(self._json_ld_buffer))
                self._capture_json_ld = False
                self._json_ld_buffer = []
            return
        if t == "title":
            self._in_title = False
        if t == "button" and self._current_control is not None:
            has_text = bool("".join(self._control_text).strip())
            if self._current_control["labeled"] == "1" or has_text:
                self.controls_labeled += 1
            self._current_control = None
            self._control_text = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._current_control is not None:
            self._control_text.append(data)
        if self._capture_json_ld:
            self._json_ld_buffer.append(data)
        if self._skip_depth == 0:
            self.text_chars += len(data.strip())


@dataclass
class ScanReport:
    url: str
    status_code: int
    latency_ms: float
    score: int
    access_score: int
    discovery_score: int
    semantics_score: int
    actionability_score: int
    has_llms_txt: bool
    has_sitemap: bool
    blocked_bots: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    head_ok: bool = True
    has_canonical: bool = False
    has_json_ld: bool = False
    html_bytes: int = 0
    text_chars: int = 0
    token_efficiency_ratio: float = 0.0
    broken_discovery_links: list[str] = field(default_factory=list)
    exposed_paths: list[str] = field(default_factory=list)


def _fetch(url: str, timeout: float, method: str = "GET") -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "meter-scan/0.2 (+https://github.com/mrAndreyIsachenko/meter-scan)"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = b"" if method.upper() == "HEAD" else resp.read(512_000)
            return resp.status, raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except urllib.error.URLError:
        return 0, ""


def _blocked_bots_from_robots(robots_txt: str) -> list[str]:
    blocked: set[str] = set()
    active_agents: list[str] = []
    saw_rule = False
    for raw_line in robots_txt.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        kl = key.lower()
        if kl == "user-agent":
            if saw_rule:
                active_agents = []
                saw_rule = False
            active_agents.append(val)
        elif kl == "disallow":
            saw_rule = True
            if val == "/":
                for agent in active_agents:
                    if agent == "*":
                        blocked.update(AGENT_BOTS)
                    else:
                        for bot in AGENT_BOTS:
                            if agent.lower() == bot.lower():
                                blocked.add(bot)
        elif kl == "allow":
            saw_rule = True
    return sorted(blocked)


def _extract_discovery_links(llms_txt: str, sitemap_xml: str, limit: int) -> list[str]:
    if limit <= 0:
        return []
    found: list[str] = []
    for match in re.finditer(r"\[[^\]]*\]\(\s*([^)\s]+)\s*\)", llms_txt):
        found.append(match.group(1))
    for match in re.finditer(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap_xml, flags=re.IGNORECASE):
        found.append(match.group(1))
    unique: list[str] = []
    for link in found:
        if link not in unique:
            unique.append(link)
    return unique[:limit]


def scan_url(
    url: str,
    timeout: float = 8.0,
    *,
    check_head: bool = False,
    verify_links: bool = False,
    max_links: int = 5,
    deny_exposed: list[str] | None = None,
) -> ScanReport:
    parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
    base = f"{parsed.scheme}://{parsed.netloc}"
    target = parsed.geturl()

    t0 = time.monotonic()
    status, body = _fetch(target, timeout=timeout)
    latency_ms = round((time.monotonic() - t0) * 1000.0, 1)

    robots_status, robots_txt = _fetch(f"{base}/robots.txt", timeout=timeout)
    llms_status, llms_txt = _fetch(f"{base}/llms.txt", timeout=timeout)
    sitemap_status, sitemap_xml = _fetch(f"{base}/sitemap.xml", timeout=timeout)

    body_bytes = len(body.encode("utf-8"))
    findings: list[str] = []
    blocked = _blocked_bots_from_robots(robots_txt) if robots_status == 200 else []
    access_score = max(0, 100 - 25 * len(blocked)) if status == 200 else 0
    if blocked:
        findings.append(f"robots.txt blocks AI user-agents: {', '.join(blocked)}")

    has_llms = llms_status == 200 and len(llms_txt.strip()) >= 20
    has_sitemap = (sitemap_status == 200 and "<urlset" in sitemap_xml.lower() or "<sitemapindex" in sitemap_xml.lower()) or (
        "sitemap:" in robots_txt.lower()
    )
    discovery_score = (55 if has_llms else 0) + (45 if has_sitemap else 0)
    if not has_llms:
        findings.append("Missing /llms.txt machine-readable site index")
    if not has_sitemap:
        findings.append("Missing /sitemap.xml discovery index")

    dom = _DOMInspector()
    if body:
        dom.feed(body)

    has_json_ld = bool(dom.json_ld_blocks)
    invalid_json_ld = False
    for block in dom.json_ld_blocks:
        try:
            json.loads(block)
        except (json.JSONDecodeError, ValueError):
            invalid_json_ld = True

    text_chars = dom.text_chars
    token_efficiency_ratio = round(text_chars / max(1, body_bytes), 4)

    if status != 200:
        semantics_score = 0
        actionability_score = 0
        findings.append(f"Primary URL returned HTTP {status}")
    else:
        semantics_score = 0
        if dom.title.strip():
            semantics_score += 25
        if dom.landmarks >= 1:
            semantics_score += 30
        else:
            findings.append("No semantic landmarks (<main>, <nav>, <article>) detected")
        if dom.headings >= 1:
            semantics_score += 20
        if dom.text_chars >= 160:
            semantics_score += 25
        else:
            findings.append("Thin initial HTML text (<160 chars) — likely client-only JS shell")

        if dom.controls_total == 0:
            actionability_score = 85 if dom.links >= 1 else 40
        else:
            ratio = dom.controls_labeled / max(1, dom.controls_total)
            actionability_score = int(round(100 * ratio))
            if ratio < 1.0:
                unlabeled = dom.controls_total - dom.controls_labeled
                findings.append(f"{unlabeled}/{dom.controls_total} interactive controls lack accessible name/label")

    if invalid_json_ld:
        semantics_score = max(0, semantics_score - 15)
        findings.append("Invalid JSON-LD structured data block")

    if body_bytes > 50_000 and token_efficiency_ratio < 0.03:
        semantics_score = max(0, semantics_score - 15)
        findings.append("Severe HTML token bloat (<3% signal-to-HTML ratio)")

    head_ok = True
    if check_head:
        head_targets: list[tuple[str, str]] = [(parsed.path or "/", target)]
        if robots_status == 200:
            head_targets.append(("/robots.txt", f"{base}/robots.txt"))
        if llms_status == 200:
            head_targets.append(("/llms.txt", f"{base}/llms.txt"))
        if sitemap_status == 200:
            head_targets.append(("/sitemap.xml", f"{base}/sitemap.xml"))
        for path, endpoint in head_targets:
            code, _ = _fetch(endpoint, timeout=timeout, method="HEAD")
            if code == 0 or code >= 400:
                head_ok = False
                access_score = max(0, access_score - 20)
                findings.append(f"HTTP HEAD failed on {path} (HTTP {code})")

    broken_discovery_links: list[str] = []
    if verify_links:
        local_hosts = {"localhost", "127.0.0.1", "::1"}
        target_host = (parsed.hostname or "").lower()
        for link in _extract_discovery_links(llms_txt, sitemap_xml, max_links):
            resolved = urllib.parse.urljoin(f"{base}/", link)
            link_host = (urllib.parse.urlparse(resolved).hostname or "").lower()
            if target_host not in local_hosts and link_host in local_hosts:
                broken_discovery_links.append(resolved)
                discovery_score = max(0, discovery_score - 20)
                findings.append(f"Discovery link targets a localhost host: {resolved}")
                continue
            code, _ = _fetch(resolved, timeout=timeout)
            if code != 200:
                broken_discovery_links.append(resolved)
                discovery_score = max(0, discovery_score - 20)
                findings.append(f"Broken discovery link (HTTP {code}): {resolved}")

    exposed_paths: list[str] = []
    if deny_exposed:
        for raw_path in deny_exposed:
            path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
            code, _ = _fetch(f"{base}{path}", timeout=timeout)
            if code == 200:
                exposed_paths.append(path)
                findings.append(f"Sensitive path publicly exposed (HTTP 200): {path}")

    overall = int(
        round(
            0.25 * access_score
            + 0.20 * discovery_score
            + 0.30 * semantics_score
            + 0.25 * actionability_score
        )
    )
    return ScanReport(
        url=target,
        status_code=status,
        latency_ms=latency_ms,
        score=overall,
        access_score=access_score,
        discovery_score=discovery_score,
        semantics_score=semantics_score,
        actionability_score=actionability_score,
        has_llms_txt=has_llms,
        has_sitemap=has_sitemap,
        blocked_bots=blocked,
        findings=findings,
        head_ok=head_ok,
        has_canonical=dom.has_canonical,
        has_json_ld=has_json_ld,
        html_bytes=body_bytes,
        text_chars=text_chars,
        token_efficiency_ratio=token_efficiency_ratio,
        broken_discovery_links=broken_discovery_links,
        exposed_paths=exposed_paths,
    )


def _bar(val: int, width: int = 20) -> str:
    filled = max(0, min(width, round(val / 100 * width)))
    return "█" * filled + "░" * (width - filled)


def _render_html(report: ScanReport) -> str:
    items = "".join(f"<li>{html.escape(f)}</li>" for f in report.findings) or "<li>No blockers found.</li>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>meter-scan report — {html.escape(report.url)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem;color:#111}"
        "code{background:#f4f4f5;padding:2px 6px;border-radius:4px}</style></head><body>"
        f"<h1>Agent Readiness: {report.score}/100</h1><p>Target: <code>{html.escape(report.url)}</code> "
        f"(HTTP {report.status_code} · {report.latency_ms} ms)</p>"
        f"<ul><li>Access: {report.access_score}/100</li><li>Discovery: {report.discovery_score}/100</li>"
        f"<li>Semantics: {report.semantics_score}/100</li><li>Actionability: {report.actionability_score}/100</li></ul>"
        f"<h2>Findings</h2><ul>{items}</ul></body></html>"
    )


def _render_matrix_html(report: MatrixReport) -> str:
    def badge_label(status: str) -> str:
        return "N/A" if status == "na" else status.upper()

    sections: list[str] = []
    for dim in report.dimensions:
        rows: list[str] = []
        for criterion in dim.criteria:
            rem_html = ""
            if criterion.remediation_cmd and criterion.status in ("fail", "warn"):
                rem_html = (
                    "<div class='rem'><code>"
                    + html.escape(criterion.remediation_cmd)
                    + "</code></div>"
                )
            rows.append(
                "<tr>"
                f"<td><span class='badge badge-{html.escape(criterion.status)}'>"
                f"{html.escape(badge_label(criterion.status))}</span></td>"
                f"<td><strong>{html.escape(criterion.title)}</strong>"
                f"<div class='detail'>{html.escape(criterion.detail)}</div>{rem_html}</td>"
                f"<td class='pts'>{criterion.points}/{criterion.max_points}</td>"
                "</tr>"
            )
        dim_badge = html.escape(badge_label(dim.status))
        sections.append(
            f"<section class='dim'><h2>{html.escape(dim.title)} "
            f"<span class='badge badge-{html.escape(dim.status)}'>{dim_badge}</span> "
            f"<span class='dimscore'>{dim.score}/{dim.max_score}</span></h2>"
            + ("<table>" + "".join(rows) + "</table>")
            + "</section>"
        )

    if report.remediation_commands:
        remediation_html = "".join(
            f"<pre><code>{html.escape(cmd)}</code></pre>" for cmd in report.remediation_commands
        )
    else:
        remediation_html = "<p>No remediation required.</p>"

    targets: list[str] = []
    if report.repo_target:
        targets.append(f"Repo: <code>{html.escape(report.repo_target)}</code>")
    if report.mcp_target:
        targets.append(f"MCP: <code>{html.escape(report.mcp_target)}</code>")
    if report.url_target:
        targets.append(f"URL: <code>{html.escape(report.url_target)}</code>")
    target_line = " &middot; ".join(targets) if targets else "Host-only audit"

    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>meter matrix report — {report.overall_score}/100 (Grade {html.escape(report.grade)})</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}"
        "code{background:#f4f4f5;padding:2px 6px;border-radius:4px}"
        ".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.75rem;font-weight:700;color:#fff}"
        ".badge-pass{background:#15803d}.badge-warn{background:#b45309}.badge-fail{background:#b91c1c}.badge-na{background:#52525b}"
        ".dim{margin:1.5rem 0;border-top:1px solid #e4e4e7;padding-top:1rem}"
        "table{width:100%;border-collapse:collapse}td{padding:.45rem .3rem;vertical-align:top;border-bottom:1px solid #f4f4f5}"
        "td.pts{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}"
        ".detail{font-size:.9rem;color:#3f3f46;margin-top:.2rem}.rem{margin-top:.35rem}"
        ".dimscore{font-size:.9rem;color:#52525b;font-weight:400}"
        ".summary{display:flex;gap:1.5rem;align-items:baseline;flex-wrap:wrap}"
        "pre{background:#f4f4f5;padding:.6rem .8rem;border-radius:6px;overflow-x:auto}"
        "</style></head><body>"
        f"<h1>Readiness Matrix: {report.overall_score}/100 (Grade {html.escape(report.grade)})</h1>"
        f"<p>{target_line} &middot; Sandbox: <code>{html.escape(report.sandbox_backend)}</code></p>"
        f"<div class='summary'><span>Failures: <strong>{report.fail_count}</strong></span>"
        f"<span>Warnings: <strong>{report.warn_count}</strong></span>"
        f"<span>Schema: <code>{html.escape(report.schema)}</code></span></div>"
        + "".join(sections)
        + "<section class='dim'><h2>Remediation Commands</h2>"
        + remediation_html
        + "</section></body></html>"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="meter",
        description="Lighthouse-style Agent Web Readiness scanner.",
        epilog="Part of the Sator Square CLI suite: meter-scan · retem-wire · tenet-lab · ereme-box · edere-eval",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="cmd")
    scan_p = sub.add_parser("scan", help="Scan a URL for AI/browser-agent readiness.")
    scan_p.add_argument("url", help="Target URL to audit (e.g. https://example.com)")
    scan_p.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    scan_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    scan_p.add_argument("--report-html", default=None, help="Optional HTML report output path")
    scan_p.add_argument("--check-head", action="store_true", help="Audit HTTP HEAD parity for crawlers")
    scan_p.add_argument("--verify-links", action="store_true", help="Verify URLs inside /llms.txt and /sitemap.xml")
    scan_p.add_argument("--max-links", type=int, default=5, help="Maximum discovery links to verify")
    scan_p.add_argument(
        "--deny-exposed",
        action="append",
        default=None,
        metavar="PATH",
        help="Fail when PATH is publicly exposed with HTTP 200 (repeatable)",
    )
    scan_p.add_argument("--min-score", type=int, default=0, help="Fail when overall score is below this threshold")
    scan_p.add_argument(
        "--check-deploy",
        action="store_true",
        help="Deployment preset: HEAD audit, link verification, and minimum score 80",
    )

    scope_p = sub.add_parser("scope", help="Passive bug-bounty/SecGym scope analyzer.")
    scope_p.add_argument("target", help="Local repo dir, catalog JSON path[#slug], or GitHub owner/repo")
    scope_p.add_argument("--offline", action="store_true", help="Block GitHub REST API lookups")
    scope_p.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    scope_p.add_argument("--min-roi", type=int, default=0, help="Fail when ROI score is below this threshold")
    scope_p.add_argument("--require-pvr", action="store_true", help="Fail unless GitHub PVR is enabled")
    scope_p.add_argument("--require-permissive-spdx", action="store_true", help="Fail unless license is permissive")
    scope_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    mcp_p = sub.add_parser("mcp-lint", help="Static MCP tool and JSON-Schema linter.")
    mcp_p.add_argument("target", help="Schema/tools JSON file path, or '-' for stdin")
    mcp_p.add_argument("--strict", action="store_true", help="Fail on warnings as well as errors")
    mcp_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    matrix_p = sub.add_parser("matrix", help="Unified readiness matrix across sandbox, MCP, repo, and web.")
    matrix_p.add_argument("--repo", default=None, help="Local repository directory to audit")
    matrix_p.add_argument("--mcp", default=None, help="MCP schema/tools JSON file to lint")
    matrix_p.add_argument("--url", default=None, help="Web URL to scan")
    matrix_p.add_argument(
        "--deny-exposed",
        action="append",
        default=None,
        metavar="PATH",
        help="Fail when PATH is publicly exposed with HTTP 200 (repeatable)",
    )
    matrix_p.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    matrix_p.add_argument("--min-score", type=int, default=0, help="Fail when overall score is below this threshold")
    matrix_p.add_argument("--strict", action="store_true", help="Require score >= 80 and zero failures/warnings")
    matrix_p.add_argument("--report-html", default=None, help="Optional HTML report output path")
    matrix_p.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    args = parser.parse_args(argv)
    if args.cmd == "scope":
        try:
            scope_report = analyze_scope(args.target, offline=args.offline, timeout=args.timeout)
        except (ValueError, OSError) as exc:
            print(f"meter scope error: {exc}", file=sys.stderr)
            return 2
        failed = (
            not scope_report.zero_fee_eligible
            or scope_report.roi_score < args.min_roi
            or (args.require_pvr and scope_report.pvr_enabled is not True)
            or (args.require_permissive_spdx and not scope_report.permissive_spdx)
        )
        scope_exit = 1 if failed else 0
        if args.json:
            print(json.dumps(asdict(scope_report), indent=2))
            return scope_exit
        pvr_label = "unknown" if scope_report.pvr_enabled is None else ("enabled" if scope_report.pvr_enabled else "disabled")
        print(f"\nmeter scope — {scope_report.target} ({scope_report.source_kind})\n")
        print(f"  ROI Score            {scope_report.roi_score:3d}/100  {_bar(scope_report.roi_score)}")
        print(f"  $0-Fee Eligible      {'yes' if scope_report.zero_fee_eligible else 'no'}")
        print(f"  Paper B Eligible     {'yes' if scope_report.paper_b_eligible else 'no'}")
        print(f"  Active               {'yes' if scope_report.active else 'no'}")
        print(f"  Pay-to-Submit        {'yes' if scope_report.pay_to_submit else 'no'}")
        print(f"  PVR                  {pvr_label}")
        print(f"  SPDX                 {scope_report.spdx_license}{' (permissive)' if scope_report.permissive_spdx else ''}")
        print(f"  Max Bounty           ${scope_report.max_bounty_usd}")
        if scope_report.contacts:
            print(f"  Contacts             {', '.join(scope_report.contacts)}")
        if scope_report.findings:
            print("\nFindings:")
            for item in scope_report.findings:
                print(f"  - {item}")
        print()
        return scope_exit
    if args.cmd == "mcp-lint":
        try:
            lint_report = lint_mcp_file(args.target)
        except OSError as exc:
            print(f"meter mcp-lint error: {exc}", file=sys.stderr)
            return 2
        lint_exit = 1 if lint_report.error_count > 0 or (args.strict and lint_report.warning_count > 0) else 0
        if args.json:
            print(json.dumps(asdict(lint_report), indent=2))
            return lint_exit
        print(f"\nmeter mcp-lint — {args.target}\n")
        print(f"  Valid          {'yes' if lint_report.valid else 'no'}")
        print(f"  Tools          {lint_report.tool_count}")
        print(f"  Errors         {lint_report.error_count}")
        print(f"  Warnings       {lint_report.warning_count}")
        if lint_report.errors or lint_report.warnings:
            print("\nIssues:")
            for issue in lint_report.errors + lint_report.warnings:
                tool_note = f" [{issue.tool}]" if issue.tool else ""
                print(f"  [{issue.severity}] {issue.code}{tool_note} at {issue.path}: {issue.message}")
        print()
        return lint_exit
    if args.cmd == "matrix":
        repo_dir: Path | None = None
        mcp_path: Path | None = None
        if args.repo is not None:
            repo_dir = Path(args.repo)
            if not repo_dir.is_dir():
                print(f"meter matrix error: --repo path does not exist or is not a directory: {args.repo}", file=sys.stderr)
                return 2
        if args.mcp is not None:
            mcp_path = Path(args.mcp)
            if not mcp_path.exists():
                print(f"meter matrix error: --mcp path does not exist: {args.mcp}", file=sys.stderr)
                return 2
        deny_exposed = args.deny_exposed if args.deny_exposed is not None else [".env", ".git/config"]
        web_report = None
        if args.url:
            web_report = scan_url(
                args.url,
                timeout=args.timeout,
                check_head=True,
                verify_links=True,
                deny_exposed=deny_exposed,
            )
        matrix_report = evaluate_readiness_matrix(
            repo_dir=repo_dir,
            mcp_path=mcp_path,
            web_report=web_report,
            url_target=args.url,
        )
        if args.report_html:
            with open(args.report_html, "w", encoding="utf-8") as fh:
                fh.write(_render_matrix_html(matrix_report))
        min_score = args.min_score
        if args.strict:
            min_score = max(min_score, 80)
        failed = matrix_report.overall_score < min_score or (
            args.strict and (matrix_report.fail_count > 0 or matrix_report.warn_count > 0)
        )
        matrix_exit = 1 if failed else 0
        if args.json:
            print(json.dumps(asdict(matrix_report), indent=2))
            return matrix_exit
        print(
            f"\nmeter matrix — overall {matrix_report.overall_score}/100 "
            f"(grade {matrix_report.grade}, sandbox {matrix_report.sandbox_backend})\n"
        )
        for dim in matrix_report.dimensions:
            if not dim.applicable:
                print(f"  {dim.title:<28} N/A (not applicable)")
                continue
            pct = round(dim.score / dim.max_score * 100) if dim.max_score else 0
            print(f"  {dim.title:<28} {dim.score:3d}/{dim.max_score:<3d} {_bar(pct)} [{dim.status.upper()}]")
            for criterion in dim.criteria:
                label = "N/A" if criterion.status == "na" else criterion.status.upper()
                print(
                    f"    [{label}] {criterion.title} "
                    f"({criterion.points}/{criterion.max_points}) — {criterion.detail}"
                )
        print("\nRemediation Commands:")
        if matrix_report.remediation_commands:
            for cmd in matrix_report.remediation_commands:
                print(f"  {cmd}")
        else:
            print("  none")
        print()
        return matrix_exit
    if args.cmd != "scan":
        parser.print_help()
        return 0

    check_head = args.check_head
    verify_links = args.verify_links
    min_score = args.min_score
    if args.check_deploy:
        check_head = True
        verify_links = True
        min_score = max(min_score, 80)

    report = scan_url(
        args.url,
        timeout=args.timeout,
        check_head=check_head,
        verify_links=verify_links,
        max_links=args.max_links,
        deny_exposed=args.deny_exposed,
    )
    exit_code = 1 if report.status_code != 200 or report.score < min_score or bool(report.exposed_paths) else 0
    if args.report_html:
        with open(args.report_html, "w", encoding="utf-8") as fh:
            fh.write(_render_html(report))

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return exit_code

    print(f"\nmeter-scan — {report.url} (HTTP {report.status_code} · {report.latency_ms} ms)\n")
    print(f"  Overall Readiness    {report.score:3d}/100  {_bar(report.score)}")
    print(f"  Bot Access           {report.access_score:3d}/100  {_bar(report.access_score)}")
    print(f"  Agent Discovery      {report.discovery_score:3d}/100  {_bar(report.discovery_score)}")
    print(f"  Semantic DOM         {report.semantics_score:3d}/100  {_bar(report.semantics_score)}")
    print(f"  Control Labeling     {report.actionability_score:3d}/100  {_bar(report.actionability_score)}")
    if report.findings:
        print("\nFindings:")
        for item in report.findings:
            print(f"  - {item}")
    print()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
