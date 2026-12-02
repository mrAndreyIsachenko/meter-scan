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
