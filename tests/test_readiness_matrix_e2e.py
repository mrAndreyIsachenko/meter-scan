from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from meter_scan.analyzers import probe_host_sandbox
from meter_scan.cli import main


def _make_handler(routes: dict[str, tuple[int, str]]):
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
            code, payload = routes.get(self.path, (404, "not found"))
            self._send(code, payload)

        def log_message(self, fmt: str, *args: object) -> None:
            return

    return _Handler


def _start_server(routes: dict[str, tuple[int, str]]):
    server = HTTPServer(("127.0.0.1", 0), _make_handler(routes))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}"


def _healthy_routes() -> dict[str, tuple[int, str]]:
    page = (
        "<!doctype html><html><head><title>Healthy Agent Portal</title>"
        "<link rel='canonical' href='/healthy'>"
        "<script type='application/ld+json'>"
        '{"@context":"https://schema.org","@type":"WebSite","name":"Healthy"}'
        "</script></head><body><main><h1>Healthy agent portal</h1><p>"
        + ("This page exposes clear semantic content for browser and AI agents. " * 4)
        + "</p><a href='/docs'>Docs</a>"
        "<button aria-label='Search docs'>Search</button></main></body></html>"
    )
    return {
        "/healthy": (200, page),
        "/docs": (
            200,
            "<!doctype html><html><head><title>Docs</title></head><body>"
            "<main><h1>Docs</h1><p>Documentation for agents.</p></main></body></html>",
        ),
        "/robots.txt": (200, "User-agent: *\nAllow: /\n"),
        "/llms.txt": (200, "# Healthy Portal\n\n- [Docs](/docs): Documentation.\n"),
        "/sitemap.xml": (
            200,
            "<?xml version='1.0'?><urlset><url><loc>/docs</loc></url></urlset>",
        ),
        "/.env": (404, "not found"),
    }


def _flawed_routes() -> dict[str, tuple[int, str]]:
    return {
        "/flawed": (
            200,
            "<!doctype html><html><head><title>Thin Shell</title></head>"
            "<body><div id='root'></div></body></html>",
        ),
        "/robots.txt": (200, "User-agent: GPTBot\nDisallow: /\n\nUser-agent: ClaudeBot\nDisallow: /\n"),
        "/llms.txt": (404, "not found"),
        "/sitemap.xml": (404, "not found"),
        "/.env": (200, "SECRET=1"),
    }


def _make_healthy_repo(root: Path) -> Path:
    repo = root / "healthy_repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "LICENSE").write_text(
        "MIT License\n\nPermission is hereby granted, free of charge.\n", encoding="utf-8"
    )
    (repo / "SECURITY.md").write_text(
        "# Security Policy\n\nReport vulnerabilities to security@tenet-lab.org.\n",
        encoding="utf-8",
    )
    (repo / ".gitignore").write_text(".env\n__pycache__/\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "healthy-demo"\nversion = "0.1.0"\nlicense = {text = "MIT"}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "test_ok.py").write_text(
        "def test_ok() -> None:\n    assert True\n", encoding="utf-8"
    )
    mcp = {
        "tools": [
            {
                "name": "run_checked",
                "description": "Run a constrained status command",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "command": {"type": "string", "enum": ["status", "version"]}
                    },
                    "required": ["command"],
                },
            }
        ]
    }
    (repo / "mcp.json").write_text(json.dumps(mcp), encoding="utf-8")
    return repo


def _make_flawed_repo(root: Path) -> Path:
    repo = root / "flawed_repo"
    repo.mkdir(parents=True)
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    mcp = {
        "tools": [
            {
                "name": "bad_tool",
                "description": "Flawed tool",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "shell_cmd": {"type": "string"},
                        "missing": {"$ref": "#/$defs/Missing"},
                    },
                },
            }
        ]
    }
    (repo / "mcp.json").write_text(json.dumps(mcp), encoding="utf-8")
    return repo


def test_matrix_full_healthy_stack_cli_json_and_open_html_e2e(tmp_path: Path, capsys: object) -> None:
    repo = _make_healthy_repo(tmp_path)
    has_live_sandbox = probe_host_sandbox() != "none"
    server, base = _start_server(_healthy_routes())
    try:
        out_html = tmp_path / "matrix_healthy.html"
        rc = main(
            [
                "matrix",
                "--repo",
                str(repo),
                "--mcp",
                str(repo / "mcp.json"),
                "--url",
                f"{base}/healthy",
                "--deny-exposed",
                "/.env",
                "--report-html",
                str(out_html),
                "--json",
                "--strict",
            ]
        )
        payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
        assert len(payload["dimensions"]) == 5
        assert all(dim["applicable"] is True for dim in payload["dimensions"])
        if has_live_sandbox:
            assert rc == 0
            assert payload["overall_score"] >= 90
            assert payload["grade"] == "A"
            assert payload["fail_count"] == 0
            assert payload["remediation_commands"] == []
        else:
            # Unprivileged CI runner (e.g., Ubuntu 24.04 AppArmor blocking userns):
            # only host_os_sandbox fails; every repo, MCP, and live HTTP check passes.
            assert rc == 1
            assert payload["sandbox_backend"] == "none"
            assert payload["overall_score"] >= 85
            non_pass = [
                c["id"]
                for dim in payload["dimensions"]
                for c in dim["criteria"]
                if c["status"] not in ("pass", "na")
            ]
            assert non_pass == ["host_os_sandbox"]

        html_text = out_html.read_text(encoding="utf-8")
        lower_html = html_text.lower()
        assert "<form" not in lower_html
        assert "<input" not in lower_html
        assert "type='email'" not in lower_html
        assert 'type="email"' not in lower_html
        for dim in payload["dimensions"]:
            assert dim["title"] in html_text
    finally:
        server.shutdown()


def test_matrix_vulnerable_stack_emits_exact_remediation_recipes_e2e(
    tmp_path: Path, capsys: object
) -> None:
    repo = _make_flawed_repo(tmp_path)
    server, base = _start_server(_flawed_routes())
    try:
        out_html = tmp_path / "matrix_flawed.html"
        rc = main(
            [
                "matrix",
                "--repo",
                str(repo),
                "--mcp",
                str(repo / "mcp.json"),
                "--url",
                f"{base}/flawed",
                "--deny-exposed",
                "/.env",
                "--report-html",
                str(out_html),
                "--json",
                "--strict",
            ]
        )
        payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
        assert rc == 1
        assert payload["overall_score"] < 60
        assert payload["fail_count"] >= 4
        commands_blob = "\n".join(payload["remediation_commands"])
        assert "meter mcp-lint" in commands_blob
        assert "meter scope" in commands_blob
        assert "ereme diff-test" in commands_blob
        assert "meter scan" in commands_blob

        html_text = out_html.read_text(encoding="utf-8")
        for cmd in payload["remediation_commands"]:
            assert html.escape(cmd) in html_text
        assert "meter mcp-lint" in html_text
        assert "meter scope" in html_text
        assert "ereme diff-test" in html_text
        assert "meter scan" in html_text
    finally:
        server.shutdown()


def test_matrix_airgapped_offline_repo_normalizes_without_url_e2e(
    tmp_path: Path, capsys: object
) -> None:
    repo = _make_healthy_repo(tmp_path)
    has_live_sandbox = probe_host_sandbox() != "none"
    rc = main(["matrix", "--repo", str(repo), "--json", "--strict"])
    payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    web_dims = [d for d in payload["dimensions"] if d["id"] == "web_agent_discoverability"]
    assert len(web_dims) == 1
    assert web_dims[0]["applicable"] is False
    if has_live_sandbox:
        assert rc == 0
        assert payload["overall_score"] >= 90
    else:
        assert rc == 1
        assert payload["overall_score"] >= 85
