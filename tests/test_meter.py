from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from meter_scan.cli import main, scan_url


class _GoodSiteHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        routes = {
            "/": (
                200,
                "<!doctype html><html><head><title>Docs Portal</title></head>"
                "<body><main><h1>API Documentation</h1>"
                "<p>" + ("Agent-readable documentation content with clear structure. " * 5) + "</p>"
                "<a href='/pricing'>Pricing</a>"
                "<button aria-label='Search docs'>Search</button>"
                "</main></body></html>",
            ),
            "/robots.txt": (200, "User-agent: *\nAllow: /\nSitemap: http://127.0.0.1/sitemap.xml\n"),
            "/llms.txt": (200, "# Docs Portal\n\n- [Pricing](/pricing): Plans and API tiers.\n"),
            "/sitemap.xml": (200, "<?xml version='1.0'?><urlset><url><loc>http://127.0.0.1/</loc></url></urlset>"),
            "/blocked": (200, "<html><body><div id='root'></div><button></button></body></html>"),
        }
        code, payload = routes.get(self.path, (404, "not found"))
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(payload.encode("utf-8"))

    def log_message(self, fmt: str, *args: object) -> None:
        return


def _page(extra_head: str = "", body_html: str | None = None) -> str:
    body = body_html if body_html is not None else (
        "<main><h1>API Documentation</h1><p>"
        + ("Agent-readable documentation content with clear structure. " * 5)
        + "</p><button aria-label='Search docs'>Search</button></main>"
    )
    return f"<!doctype html><html><head><title>Docs Portal</title>{extra_head}</head><body>{body}</body></html>"


def _make_handler(routes: dict[str, tuple[int, str]], *, head_mode: str = "echo"):
    class _Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, payload: str) -> None:
            data = payload.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            code, payload = routes.get(self.path, (404, "not found"))
            self._send(code, payload)

        def do_HEAD(self) -> None:  # noqa: N802
            if head_mode == "405":
                self._send(405, "")
                return
            code, payload = routes.get(self.path, (404, "not found"))
            self._send(code, payload)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    return _Handler


def _serve(handler_cls: type) -> object:
    from contextlib import contextmanager

    @contextmanager
    def _ctx():
        server = HTTPServer(("127.0.0.1", 0), handler_cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()

    return _ctx()


def test_meter_scan_scores_healthy_and_thin_pages(tmp_path: Path, capsys: object) -> None:
    server = HTTPServer(("127.0.0.1", 0), _GoodSiteHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        good = scan_url(f"http://127.0.0.1:{port}/")
        assert good.score == 100
        assert good.has_llms_txt is True
        assert good.has_sitemap is True
        assert good.findings == []

        thin = scan_url(f"http://127.0.0.1:{port}/blocked")
        assert thin.semantics_score == 0
        assert thin.actionability_score == 0
        assert any("unlabeled" in f or "lack accessible" in f for f in thin.findings)

        html_out = tmp_path / "report.html"
        rc = main(["scan", f"http://127.0.0.1:{port}/", "--json", "--report-html", str(html_out)])
        assert rc == 0
        assert html_out.exists()
        parsed = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
        assert parsed["score"] == 100
    finally:
        server.shutdown()


def test_check_head_detects_405_and_passes_on_200() -> None:
    routes = {
        "/": (200, _page()),
        "/robots.txt": (200, "User-agent: *\nAllow: /\n"),
        "/llms.txt": (200, "# Docs Portal\n\n- [Pricing](/pricing): Plans.\n"),
        "/sitemap.xml": (200, "<?xml version='1.0'?><urlset></urlset>"),
    }
    with _serve(_make_handler(routes, head_mode="405")) as base:  # type: ignore[attr-defined]
        broken = scan_url(f"{base}/", check_head=True)
    assert broken.head_ok is False
    assert any(item.startswith("HTTP HEAD failed on /robots.txt (HTTP 405)") for item in broken.findings)
    assert broken.access_score < 100

    with _serve(_make_handler(routes, head_mode="echo")) as base:  # type: ignore[attr-defined]
        healthy = scan_url(f"{base}/", check_head=True)
    assert healthy.head_ok is True
    assert not any("HTTP HEAD failed" in item for item in healthy.findings)


def test_json_ld_and_canonical_detection() -> None:
    long_ld = (
        '{"@context": "https://schema.org", "@type": "WebSite", "description": "' + ("x" * 400) + '"}'
    )
    valid_head = (
        "<link rel='canonical' href='https://example.com/docs'>"
        f"<script type='application/ld+json'>{long_ld}</script>"
    )
    routes = {
        "/": (200, _page(extra_head=valid_head, body_html="<main><h1>Docs</h1><p>Short text.</p></main>")),
        "/robots.txt": (200, "User-agent: *\nAllow: /\n"),
        "/llms.txt": (200, "# Docs\n\n- [Home](/): home.\n"),
        "/sitemap.xml": (200, "<?xml version='1.0'?><urlset></urlset>"),
    }
    with _serve(_make_handler(routes)) as base:  # type: ignore[attr-defined]
        valid = scan_url(f"{base}/")
    assert valid.has_canonical is True
    assert valid.has_json_ld is True
    assert not any("Invalid JSON-LD" in item for item in valid.findings)
    assert valid.text_chars < 100

    invalid_routes = dict(routes)
    invalid_routes["/"] = (200, _page(extra_head="<script type='application/ld+json'>{not valid json</script>"))
    with _serve(_make_handler(invalid_routes)) as base:  # type: ignore[attr-defined]
        invalid = scan_url(f"{base}/")
    assert invalid.has_json_ld is True
    assert any("Invalid JSON-LD structured data block" in item for item in invalid.findings)
    assert invalid.has_canonical is False


def test_verify_links_catches_404_in_llms_txt() -> None:
    routes = {
        "/": (200, _page()),
        "/robots.txt": (200, "User-agent: *\nAllow: /\n"),
        "/llms.txt": (200, "# Docs\n\n- [Home](/): home.\n- [Missing](/missing-page): gone.\n"),
        "/sitemap.xml": (200, "<?xml version='1.0'?><urlset></urlset>"),
    }
    with _serve(_make_handler(routes)) as base:  # type: ignore[attr-defined]
        report = scan_url(f"{base}/", verify_links=True)
    assert f"{base}/missing-page" in report.broken_discovery_links
    assert any("Broken discovery link" in item for item in report.findings)
    assert report.discovery_score < 100


def test_deny_exposed_and_min_score_gate(tmp_path: Path, capsys: object) -> None:
    routes = {
        "/": (200, _page()),
        "/robots.txt": (200, "User-agent: *\nAllow: /\n"),
        "/llms.txt": (200, "# Docs\n\n- [Home](/): home.\n"),
        "/sitemap.xml": (200, "<?xml version='1.0'?><urlset></urlset>"),
        "/api/docs": (200, '{"openapi": "3.0.0"}'),
    }
    with _serve(_make_handler(routes)) as base:  # type: ignore[attr-defined]
        report = scan_url(f"{base}/", deny_exposed=["/api/docs"])
        assert report.exposed_paths == ["/api/docs"]
        assert any("Sensitive path publicly exposed (HTTP 200): /api/docs" in item for item in report.findings)

        rc = main(["scan", f"{base}/", "--json", "--deny-exposed", "/api/docs"])
        assert rc == 1
        parsed = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
        assert parsed["exposed_paths"] == ["/api/docs"]

        assert main(["scan", f"{base}/", "--json", "--min-score", "80"]) == 0
        assert main(["scan", f"{base}/", "--json", "--min-score", "101"]) == 1
