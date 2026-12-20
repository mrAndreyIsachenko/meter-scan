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

from meter_scan.analyzers import analyze_scope, lint_mcp_file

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
        self.has_og_title = False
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
