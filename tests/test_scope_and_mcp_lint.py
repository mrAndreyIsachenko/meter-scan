from __future__ import annotations

import base64
import json
import urllib.request

import pytest

from meter_scan.analyzers import analyze_scope, lint_mcp_file, lint_mcp_schema
from meter_scan.cli import main


def _write(path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _tool(name: str, schema: object) -> dict:
    return {"name": name, "description": "Tool description", "inputSchema": schema}


def _json_file(tmp_path, name: str, payload: object):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_scope_refuses_vendor_url_without_http(monkeypatch):
    def _forbidden(*args, **kwargs):
        raise AssertionError("vendor URL must never trigger an HTTP request")

    monkeypatch.setattr(urllib.request, "urlopen", _forbidden)
    with pytest.raises(ValueError, match="passive"):
        analyze_scope("https://vendor.example.com")
    assert main(["scope", "https://vendor.example.com"]) == 2


def test_scope_local_repo_eligible_and_cli_passes(tmp_path, capsys):
    repo = tmp_path / "repo"
    _write(repo / "SECURITY.md", "# Security\nReport via /security/advisories/new.\nOut of scope: rate limit issues.\n")
    _write(repo / ".well-known/security.txt", "Contact: mailto:sec@example.org\nExpires: 2028-01-01T00:00:00Z\n")
    _write(repo / "LICENSE", "MIT License\n\nPermission is hereby granted.\n")
    report = analyze_scope(str(repo))
    assert report.source_kind == "local_repo"
    assert report.pvr_enabled is True
    assert report.permissive_spdx is True
    assert report.zero_fee_eligible is True
    assert report.paper_b_eligible is True
    assert report.roi_score >= 80
    assert report.has_security_md and report.has_security_txt
    assert not report.security_txt_expired
    assert any("rate limit" in line.lower() for line in report.exclusions)
    assert "mailto:sec@example.org" in report.contacts
    rc = main(["scope", str(repo), "--json", "--min-roi", "80", "--require-permissive-spdx"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["roi_score"] >= 80


def test_scope_expired_security_txt_and_gpl(tmp_path):
    repo = tmp_path / "repo"
    _write(repo / ".well-known/security.txt", "Contact: mailto:sec@example.org\nExpires: 2020-01-01T00:00:00Z\n")
    _write(repo / "LICENSE", "GNU GENERAL PUBLIC LICENSE\nVersion 3\n")
    report = analyze_scope(str(repo))
    assert report.security_txt_expired is True
    assert report.permissive_spdx is False
    assert report.paper_b_eligible is False
    assert report.zero_fee_eligible is False


@pytest.mark.parametrize(
    "item",
    [
        {"spdx": "MIT", "pvr": True, "payToSubmit": True},
        {"spdx": "MIT", "pvr": True, "endDate": "2020-01-01T00:00:00Z"},
    ],
)
def test_scope_catalog_pay_to_submit_or_expired(tmp_path, item):
    path = _json_file(tmp_path, "catalog.json", item)
    report = analyze_scope(str(path))
    assert report.source_kind == "catalog_json"
    assert report.roi_score == 0
    assert report.zero_fee_eligible is False
    assert main(["scope", str(path)]) == 1


def test_scope_github_slug_only_requests_github_api(monkeypatch):
    requested: list[str] = []

    class _Response:
        def __init__(self, payload: dict) -> None:
            self.status = 200
            self._data = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._data

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

    routes = {
        "https://api.github.com/repos/owner/repo": {"license": {"spdx_id": "MIT"}},
        "https://api.github.com/repos/owner/repo/private-vulnerability-reporting": {"enabled": True},
        "https://api.github.com/repos/owner/repo/contents/SECURITY.md": {
            "content": base64.b64encode(b"# Security\n/security/advisories/new\n").decode("ascii"),
        },
    }

    def _fake_urlopen(request, timeout=None):
        url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
        requested.append(url)
        if url not in routes:
            raise AssertionError(f"unexpected URL requested: {url}")
        return _Response(routes[url])

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    report = analyze_scope("owner/repo")
    assert report.source_kind == "github_api"
    assert report.spdx_license == "MIT"
    assert report.pvr_enabled is True
    assert report.has_security_md is True
    assert requested and all(url.startswith("https://api.github.com/") for url in requested)


def test_scope_offline_blocks_github_lookup(monkeypatch):
    def _forbidden(*args, **kwargs):
        raise AssertionError("offline mode must not perform HTTP requests")

    monkeypatch.setattr(urllib.request, "urlopen", _forbidden)
    assert main(["scope", "owner/repo", "--offline"]) == 2


@pytest.mark.parametrize(
    "defs,start_ref",
    [
        ({"Node": {"$ref": "#/$defs/Node"}}, "#/$defs/Node"),
        (
            {"A": {"$ref": "#/$defs/B"}, "B": {"$ref": "#/$defs/C"}, "C": {"$ref": "#/$defs/A"}},
            "#/$defs/A",
        ),
    ],
)
def test_mcp_lint_cyclic_refs_terminate_and_fail(tmp_path, defs, start_ref):
    schema = {"type": "object", "properties": {"node": {"$ref": start_ref}}, "$defs": defs}
    payload = {"tools": [_tool("cycle_tool", schema)]}
    report = lint_mcp_schema(payload)
    assert report.valid is False
    assert any(issue.code == "cyclic_ref" for issue in report.errors)
    path = _json_file(tmp_path, "cycle.json", payload)
    assert main(["mcp-lint", str(path), "--json"]) == 1


def test_mcp_lint_dangling_ref(tmp_path):
    schema = {"type": "object", "properties": {"x": {"$ref": "#/$defs/Missing"}}}
    payload = {"tools": [_tool("dangling_tool", schema)]}
    report = lint_mcp_schema(payload)
    assert report.valid is False
    assert any(issue.code == "dangling_ref" for issue in report.errors)
    path = _json_file(tmp_path, "dangling.json", payload)
    assert main(["mcp-lint", str(path), "--json"]) == 1


def test_mcp_lint_invalid_list_tools_entries():
    payload = {
        "tools": [
            _tool("string_schema", {"type": "string"}),
            _tool("non_dict_schema", []),
            _tool("bad name!", {"type": "object"}),
        ]
    }
    report = lint_mcp_schema(payload)
    codes = {issue.code for issue in report.errors}
    assert report.valid is False
    assert "invalid_input_schema" in codes
    assert "invalid_tool_name" in codes
    assert report.error_count >= 3


def test_mcp_lint_valid_and_dangerous_param_warning(tmp_path, capsys):
    valid = {"tools": [_tool("search", {"type": "object", "properties": {"term": {"type": "string"}}, "required": ["term"]})]}
    valid_path = _json_file(tmp_path, "valid.json", valid)
    valid_report = lint_mcp_file(str(valid_path))
    assert valid_report.valid is True
    assert valid_report.error_count == 0
    assert valid_report.warning_count == 0
    assert main(["mcp-lint", str(valid_path), "--json"]) == 0
    capsys.readouterr()

    unsafe = {"tools": [_tool("run", {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]})]}
    unsafe_path = _json_file(tmp_path, "unsafe.json", unsafe)
    unsafe_report = lint_mcp_file(str(unsafe_path))
    assert unsafe_report.valid is True
    assert unsafe_report.error_count == 0
    assert any(issue.code == "unconstrained_dangerous_param" for issue in unsafe_report.warnings)
    assert main(["mcp-lint", str(unsafe_path), "--json"]) == 0
    capsys.readouterr()
    assert main(["mcp-lint", str(unsafe_path), "--strict"]) == 1
