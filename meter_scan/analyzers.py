"""Passive bug-bounty scope analyzer and static MCP schema linter."""
from __future__ import annotations

import base64
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
PERMISSIVE_SPDX = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unlicense", "CC0-1.0"})
EXCLUSION_LINE_RE = re.compile(r"\b(out[- ]of[- ]scope|exclud|do not report|ineligib|non-qualif|known issue|denial of service|rate limit|self-xss)\b", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https://[^\s<>)\]'\"]+")
_DANGER_RE = re.compile(r"^(command|cmd|shell|exec|path|file_path|filepath|url|uri|sql|query)$", re.I)
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_MISSING = object()
@dataclass
class ScopeReport:
    target: str; source_kind: str; active: bool; pay_to_submit: bool; pvr_enabled: bool | None
    spdx_license: str; permissive_spdx: bool; has_security_md: bool; has_security_txt: bool; security_txt_expired: bool
    contacts: list[str]; exclusions: list[str]; max_bounty_usd: int; roi_score: int
    zero_fee_eligible: bool; paper_b_eligible: bool; findings: list[str]
def parse_security_txt(raw: str, *, now: datetime.datetime | None = None) -> dict:
    contacts: list[str] = []; policies: list[str] = []; expires: str | None = None
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s: continue
        key, val = s.split(":", 1); key = key.strip().lower(); val = val.strip()
        if not val: continue
        if key == "contact": contacts.append(val)
        elif key == "policy": policies.append(val)
        elif key == "expires" and expires is None: expires = val
    expired = False
    if expires:
        try:
            exp = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
            exp = exp.replace(tzinfo=datetime.timezone.utc) if exp.tzinfo is None else exp
            now_dt = now or datetime.datetime.now(datetime.timezone.utc)
            now_dt = now_dt.replace(tzinfo=datetime.timezone.utc) if now_dt.tzinfo is None else now_dt
            expired = exp < now_dt
        except ValueError: expired = False
    return {"contacts": contacts, "expires": expires, "expired": expired, "policies": policies}
def parse_security_md(raw: str) -> dict:
    exclusions: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if s and EXCLUSION_LINE_RE.search(s):
            exclusions.append(s)
            if len(exclusions) >= 12: break
    contacts: list[str] = []
    for m in _EMAIL_RE.findall(raw):
        if m not in contacts: contacts.append(m)
    for m in _URL_RE.findall(raw):
        if ("security" in m.lower() or "advisories" in m.lower() or "vulnerab" in m.lower()) and m not in contacts: contacts.append(m)
    low = raw.lower()
    return {"exclusions": exclusions, "contacts": contacts, "mentions_pvr": "/security/advisories/new" in low or "private vulnerability reporting" in low}
def detect_local_spdx(repo_dir: Path) -> str:
    py = repo_dir / "pyproject.toml"
    if py.is_file():
        try:
            m = re.search(r"^\s*license\s*=\s*(?:{\s*text\s*=\s*)?[\"']([^\"']+)[\"']", py.read_text(encoding="utf-8", errors="replace"), re.MULTILINE)
            if m and m.group(1).strip(): return m.group(1).strip()
        except OSError: pass
    pkg = repo_dir / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict) and isinstance(data.get("license"), str) and data["license"].strip(): return data["license"].strip()
        except (OSError, json.JSONDecodeError): pass
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        p = repo_dir / name
        if not p.is_file(): continue
        try: low = p.read_text(encoding="utf-8", errors="replace").lower()
        except OSError: continue
        if "mit license" in low: return "MIT"
        if "apache license" in low and "2.0" in low: return "Apache-2.0"
        if "bsd 2-clause" in low: return "BSD-2-Clause"
        if "bsd 3-clause" in low or "redistribution and use" in low: return "BSD-3-Clause"
        if "agpl" in low or "affero" in low: return "AGPL"
        if "gnu general public license" in low: return "GPL"
        if "business source license" in low: return "BUSL-1.1"
        break
    return "UNKNOWN"
def _compute_scope_scores(*, active: bool, pay_to_submit: bool, pvr_enabled: bool | None, spdx_license: str,
    has_security_md: bool, has_security_txt: bool, security_txt_expired: bool, max_bounty_usd: int) -> tuple[int, bool, bool, list[str]]:
    permissive_spdx = spdx_license in PERMISSIVE_SPDX; has_channel = has_security_md or has_security_txt
    zero_fee_eligible = bool(active and not pay_to_submit and (pvr_enabled is True or has_channel) and not security_txt_expired)
    paper_b_eligible = bool(active and not pay_to_submit and permissive_spdx); findings: list[str] = []
    if pay_to_submit: findings.append("Pay-to-Submit fee detected — blocked for $0-fee hunting")
    if not active: findings.append("Program inactive/paused/expired")
    if security_txt_expired: findings.append("security.txt Expires timestamp is in the past")
    if pvr_enabled is False: findings.append("GitHub Private Vulnerability Reporting (PVR) disabled")
    if pvr_enabled is None: findings.append("GitHub Private Vulnerability Reporting (PVR) status unknown")
    if not permissive_spdx: findings.append("Non-permissive or unknown SPDX license — ineligible for SecGym Paper B")
    if active and not pay_to_submit and not (pvr_enabled is True or has_channel):
        findings.append("No PVR or security contact found — $0-fee eligibility requires a disclosure channel")
    if active and not pay_to_submit and max_bounty_usd <= 0: findings.append("No public bounty amount listed")
    if pay_to_submit or not active: roi_score = 0
    else:
        pvr_part = 35 if pvr_enabled is True else (0 if pvr_enabled is False else (15 if has_channel else 0))
        roi_score = max(0, min(100, 20 + pvr_part + (25 if permissive_spdx else 0) + (10 if has_channel and not security_txt_expired else 0) + (10 if max_bounty_usd > 0 else 0)))
    return roi_score, zero_fee_eligible, paper_b_eligible, findings
def _read_first(root: Path, rels: tuple[str, ...]) -> tuple[bool, str]:
    for rel in rels:
        p = root / rel
        if p.is_file():
            try: return True, p.read_text(encoding="utf-8", errors="replace")
            except OSError: continue
    return False, ""
def _parse_date(value: object) -> datetime.datetime | None:
    if not value: return None
    try: dt = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError: return None
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)
def _parse_github_slug(target: str) -> tuple[str, str] | None:
    t = target.strip()
    if t.startswith("github:"): t = t[len("github:"):]
    if t.startswith(("http://", "https://")):
        u = urllib.parse.urlparse(t)
        if (u.hostname or "").lower() not in ("github.com", "www.github.com"): return None
        parts = [p for p in u.path.split("/") if p]
    else: parts = [p for p in t.split("/") if p]
    if len(parts) < 2: return None
    return parts[0], (parts[1][:-4] if parts[1].endswith(".git") else parts[1])
def _http_get(url: str, timeout: float, token: str | None) -> tuple[int, str]:
    headers = {"User-Agent": "meter-scan/0.2", "Accept": "application/vnd.github+json"}
    if token: headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc: return exc.code, ""
    except urllib.error.URLError: return 0, ""
def analyze_scope(target: str, *, offline: bool = False, timeout: float = 8.0) -> ScopeReport:
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() not in ("github.com", "www.github.com"):
        raise ValueError("meter scope is strictly 100% passive and refuses direct probes to vendor URLs; pass a local directory, catalog JSON, or GitHub owner/repo")
    base_target, _, frag = target.partition("#"); path = Path(base_target)
    active, pay_to_submit, pvr_enabled, spdx = True, False, None, "UNKNOWN"
    has_security_md = has_security_txt = security_txt_expired = False
    contacts: list[str] = []; exclusions: list[str] = []; max_bounty_usd = 0; source_kind = "local_repo"
    if path.is_file():
        source_kind = "catalog_json"; data = json.loads(path.read_text(encoding="utf-8", errors="replace")); items: list = []
        if isinstance(data, dict):
            for key in ("programs", "bounties", "items"):
                if isinstance(data.get(key), list): items = data[key]; break
            if not items: items = [data]
        elif isinstance(data, list): items = data
        selected: dict = {}
        if frag: selected = next((it for it in items if isinstance(it, dict) and str(it.get("slug") or it.get("id") or it.get("repo") or "") == frag), {})
        if not selected and items and isinstance(items[0], dict): selected = items[0]
        item = selected; features = str(item.get("features", "")).lower()
        pay_to_submit = bool(item.get("pay_to_submit") or item.get("payToSubmit") or "pay to submit" in features)
        paused = bool(item.get("paused") or item.get("invite_only") or item.get("inviteOnly"))
        end_dt = _parse_date(item.get("endDate") or item.get("end_date")); active = not paused
        if end_dt is not None and end_dt < datetime.datetime.now(datetime.timezone.utc): active = False
        spdx = str(item.get("spdx") or item.get("spdx_id") or item.get("license") or "UNKNOWN")
        raw_pvr = item.get("pvr_enabled", item.get("pvr")); pvr_enabled = bool(raw_pvr) if raw_pvr is not None else None
        try: max_bounty_usd = int(item.get("maxBounty") or item.get("max_bounty") or 0)
        except (TypeError, ValueError): max_bounty_usd = 0
        raw_ex = item.get("outOfScopeAndRules", item.get("out_of_scope", []))
        exclusions = [raw_ex] if isinstance(raw_ex, str) else ([str(x) for x in raw_ex] if isinstance(raw_ex, list) else [])
    elif path.is_dir():
        has_security_md, md_raw = _read_first(path, ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"))
        if has_security_md:
            md = parse_security_md(md_raw); exclusions = md["exclusions"]; contacts = list(md["contacts"]); pvr_enabled = True if md["mentions_pvr"] else None
        has_security_txt, txt_raw = _read_first(path, (".well-known/security.txt", "security.txt"))
        if has_security_txt:
            sec = parse_security_txt(txt_raw); security_txt_expired = sec["expired"]
            contacts.extend(c for c in sec["contacts"] if c not in contacts)
        spdx = detect_local_spdx(path)
    else:
        slug = _parse_github_slug(target)
        if slug is None: raise ValueError("Unsupported target: pass a local directory, catalog JSON file, or GitHub owner/repo")
        if offline: raise ValueError("Offline mode blocks GitHub REST API lookup")
        source_kind = "github_api"; owner, repo = slug; token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"); api = f"https://api.github.com/repos/{owner}/{repo}"
        status, body = _http_get(api, timeout, token)
        if status != 200: raise ValueError(f"GitHub API returned HTTP {status} for {owner}/{repo}")
        try: repo_json = json.loads(body)
        except json.JSONDecodeError: repo_json = {}
        if not isinstance(repo_json, dict): repo_json = {}
        active = not bool(repo_json.get("archived") or repo_json.get("disabled")); spdx = (repo_json.get("license") or {}).get("spdx_id") or "UNKNOWN"
        if spdx == "NOASSERTION": spdx = "UNKNOWN"
        pstatus, pbody = _http_get(f"{api}/private-vulnerability-reporting", timeout, token)
        if pstatus == 200:
            try: pvr_enabled = bool(json.loads(pbody).get("enabled"))
            except (json.JSONDecodeError, AttributeError): pvr_enabled = False
        elif pstatus == 404: pvr_enabled = False
        elif pstatus in (401, 403) or pstatus != 200: pvr_enabled = None
        for sec_path in ("SECURITY.md", ".github/SECURITY.md"):
            cstatus, cbody = _http_get(f"{api}/contents/{sec_path}", timeout, token)
            if cstatus == 200:
                try: raw_md = base64.b64decode(json.loads(cbody).get("content", "")).decode("utf-8", errors="replace")
                except (json.JSONDecodeError, ValueError, AttributeError): raw_md = ""
                if raw_md:
                    has_security_md = True; md = parse_security_md(raw_md); exclusions = md["exclusions"]; contacts = list(md["contacts"]); break
    roi_score, zero_fee_eligible, paper_b_eligible, findings = _compute_scope_scores(
        active=active, pay_to_submit=pay_to_submit, pvr_enabled=pvr_enabled, spdx_license=spdx,
        has_security_md=has_security_md, has_security_txt=has_security_txt, security_txt_expired=security_txt_expired, max_bounty_usd=max_bounty_usd)
    return ScopeReport(target=target, source_kind=source_kind, active=active, pay_to_submit=pay_to_submit, pvr_enabled=pvr_enabled,
        spdx_license=spdx, permissive_spdx=spdx in PERMISSIVE_SPDX, has_security_md=has_security_md,
        has_security_txt=has_security_txt, security_txt_expired=security_txt_expired, contacts=contacts,
        exclusions=exclusions, max_bounty_usd=max_bounty_usd, roi_score=roi_score, zero_fee_eligible=zero_fee_eligible,
        paper_b_eligible=paper_b_eligible, findings=findings)
@dataclass
class McpLintIssue:
    code: str; severity: str; path: str; tool: str | None; message: str
@dataclass
class McpLintReport:
    valid: bool; tool_count: int; error_count: int; warning_count: int
    errors: list[McpLintIssue]; warnings: list[McpLintIssue]
def _resolve_pointer(doc_root: object, ref: str) -> object:
    if ref == "#": return doc_root
    if not ref.startswith("#/"): return _MISSING
    cur = doc_root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict):
            if part not in cur: return _MISSING
            cur = cur[part]
        elif isinstance(cur, list):
            try: cur = cur[int(part)]
            except (ValueError, IndexError): return _MISSING
        else: return _MISSING
    return cur
def lint_mcp_schema(payload: object) -> McpLintReport:
    errors: list[McpLintIssue] = []; warnings: list[McpLintIssue] = []
    seen_refs: set[tuple[str, str]] = set(); seen_cycles: set[frozenset[str]] = set()
    def add(sev: str, code: str, path: str, tool: str | None, msg: str) -> None:
        (errors if sev == "error" else warnings).append(McpLintIssue(code, sev, path, tool, msg))
    def check_ref(ref: str, path: str, tool: str | None, doc_root: object) -> None:
        chain = [ref]; seen = {ref: 0}; cur = ref
        while True:
            target = _resolve_pointer(doc_root, cur)
            if target is _MISSING:
                key = ("dangling", f"{tool}:{cur}:{path}")
                if key not in seen_refs:
                    seen_refs.add(key); add("error", "dangling_ref", path, tool, f"Unresolvable local $ref: {cur}")
                return
            if not (isinstance(target, dict) and isinstance(target.get("$ref"), str)): return
            nxt = target["$ref"]
            if nxt in seen:
                cyc = chain[seen[nxt]:] + [nxt]; key_set = frozenset(cyc)
                if key_set not in seen_cycles:
                    seen_cycles.add(key_set); add("error", "cyclic_ref", path, tool, "Cyclic $ref chain: " + " -> ".join(cyc))
                return
            seen[nxt] = len(chain); chain.append(nxt); cur = nxt
    def walk(node: object, doc_root: object, path: str, tool: str | None) -> None:
        if isinstance(node, list):
            for idx, item in enumerate(node): walk(item, doc_root, f"{path}[{idx}]", tool)
            return
        if not isinstance(node, dict): return
        if isinstance(node.get("$ref"), str): check_ref(node["$ref"], f"{path}.$ref", tool, doc_root)
        if "properties" in node:
            props = node["properties"]
            if not isinstance(props, dict): add("error", "invalid_properties", f"{path}.properties", tool, "'properties' must be an object")
            else:
                for key, val in props.items():
                    ppath = f"{path}.properties.{key}"
                    if not isinstance(val, (dict, bool)): add("error", "invalid_properties", ppath, tool, "Property schema must be an object or boolean")
                    elif isinstance(val, dict):
                        if _DANGER_RE.match(key) and val.get("type") == "string" and not any(k in val for k in ("enum", "pattern", "maxLength", "format")):
                            add("warning", "unconstrained_dangerous_param", ppath, tool, f"Dangerous string parameter '{key}' has no enum/pattern/maxLength/format constraint")
                        walk(val, doc_root, ppath, tool)
        if "required" in node:
            req = node["required"]
            if not (isinstance(req, list) and all(isinstance(x, str) for x in req) and len(set(req)) == len(req)):
                add("error", "invalid_required", f"{path}.required", tool, "'required' must be a unique list of strings")
            elif node.get("additionalProperties") is False and isinstance(node.get("properties"), dict):
                for key in req:
                    if key not in node["properties"]: add("error", "invalid_required", f"{path}.required", tool, f"Required key '{key}' is not defined in properties")
        if "enum" in node and not (isinstance(node["enum"], list) and len(node["enum"]) > 0):
            add("error", "invalid_enum", f"{path}.enum", tool, "'enum' must be a non-empty list")
        if node.get("type") == "array" and "items" not in node: add("warning", "missing_array_items", path, tool, "Array schema is missing 'items'")
        for key, val in node.items():
            if key not in ("properties", "required", "enum", "$ref", "default", "example", "examples", "const"): walk(val, doc_root, f"{path}.{key}", tool)
    tools: list | None = None; standalone = False
    if isinstance(payload, dict) and isinstance(payload.get("result"), dict) and isinstance(payload["result"].get("tools"), list): tools = payload["result"]["tools"]
    elif isinstance(payload, dict) and isinstance(payload.get("tools"), list): tools = payload["tools"]
    elif isinstance(payload, list): tools = payload
    elif isinstance(payload, dict) and "name" in payload and ("inputSchema" in payload or "input_schema" in payload): tools = [payload]
    else: standalone = True
    tool_count = 0
    if standalone: walk(payload, payload, "$", None)
    else:
        assert tools is not None; tool_count = len(tools)
        for idx, tool in enumerate(tools):
            tpath = f"tools[{idx}]"
            if not isinstance(tool, dict): add("error", "invalid_tool_entry", tpath, None, "Tool entry must be an object"); continue
            name = tool.get("name"); tname = name if isinstance(name, str) else None
            if not isinstance(name, str) or not name or not _TOOL_NAME_RE.match(name):
                add("error", "invalid_tool_name", f"{tpath}.name", tname, "Tool name must match ^[A-Za-z0-9_-]{1,64}$")
            desc = tool.get("description")
            if not isinstance(desc, str) or not desc.strip(): add("warning", "missing_tool_description", f"{tpath}.description", tname, "Tool description is missing or empty")
            schema = tool.get("inputSchema", tool.get("input_schema", _MISSING)); spath = f"{tname or tpath}.inputSchema"
            if not isinstance(schema, dict): add("error", "invalid_input_schema", spath, tname, "Tool inputSchema is missing or not an object")
            else:
                if schema.get("type") != "object": add("error", "invalid_input_schema", f"{spath}.type", tname, "Root inputSchema type must be 'object'")
                walk(schema, schema, spath, tname)
    return McpLintReport(valid=(len(errors) == 0), tool_count=tool_count, error_count=len(errors), warning_count=len(warnings), errors=errors, warnings=warnings)
def lint_mcp_file(path: str) -> McpLintReport:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    try: payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        issue = McpLintIssue("invalid_json", "error", path, None, f"Invalid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})")
        return McpLintReport(valid=False, tool_count=0, error_count=1, warning_count=0, errors=[issue], warnings=[])
    return lint_mcp_schema(payload)


@dataclass
class MatrixCriterion:
    id: str; dimension: str; title: str; status: str; points: int; max_points: int; detail: str
    remediation_cmd: str = ""


@dataclass
class MatrixDimension:
    id: str; title: str; applicable: bool; score: int; max_score: int; status: str
    criteria: list[MatrixCriterion]


@dataclass
class MatrixReport:
    schema: str; overall_score: int; grade: str; sandbox_backend: str
    repo_target: str | None; mcp_target: str | None; url_target: str | None
    dimensions: list[MatrixDimension]; remediation_commands: list[str]
    fail_count: int; warn_count: int


def probe_host_sandbox(sandbox_backend_override: str | None = None) -> str:
    if sandbox_backend_override is not None:
        return sandbox_backend_override
    if sys.platform == "darwin":
        cmd = ["sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=1.0)
        except (OSError, subprocess.SubprocessError):
            return "none"
        if proc.returncode == 0:
            return "seatbelt"
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace").lower()
        if Path("/usr/bin/sandbox-exec").exists() and "sandbox" in stderr:
            return "seatbelt"
        return "none"
    if sys.platform == "linux":
        cmd = [
            "bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp", "--unshare-pid", "--die-with-parent", "--", "/bin/true",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=1.0)
        except (OSError, subprocess.SubprocessError):
            return "none"
        return "bwrap" if proc.returncode == 0 else "none"
    return "none"


def _dimension_status(criteria: list[MatrixCriterion]) -> str:
    if not criteria or all(c.status == "na" for c in criteria):
        return "na"
    if any(c.status == "fail" for c in criteria):
        return "fail"
    if any(c.status == "warn" for c in criteria):
        return "warn"
    return "pass"


def _gitignore_ignores_env(repo_dir: Path) -> bool:
    gi = repo_dir / ".gitignore"
    if not gi.is_file():
        return False
    try:
        lines = gi.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s in (".env", "/.env", "*.env", ".env*"):
            return True
    return False


_PRUNED_WALK_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "target", "dist", "build",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "results",
})


def _iter_repo_filenames(repo_dir: Path):
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in _PRUNED_WALK_DIRS]
        for fname in files:
            yield root, fname


def _repo_leaks_secrets(repo_dir: Path) -> bool:
    if (repo_dir / ".env").is_file() and not _gitignore_ignores_env(repo_dir):
        return True
    for _root, fname in _iter_repo_filenames(repo_dir):
        if fname in ("id_rsa", "id_ed25519"):
            return True
    return False


def _repo_has_tests(repo_dir: Path) -> bool:
    tests_dir = repo_dir / "tests"
    if tests_dir.is_dir():
        for _root, _dirs, files in os.walk(tests_dir):
            if files:
                return True
    for _root, n in _iter_repo_filenames(repo_dir):
        if n.startswith("test_") and n.endswith(".py"):
            return True
        if n.endswith("_test.go") or n.endswith(".test.ts"):
            return True
    return False


def evaluate_readiness_matrix(
    *,
    repo_dir: Path | None = None,
    mcp_path: Path | None = None,
    web_report: object | None = None,
    url_target: str | None = None,
) -> MatrixReport:
    if mcp_path is None and repo_dir is not None:
        for name in ("mcp.json", ".mcp.json", "tools.json"):
            candidate = repo_dir / name
            if candidate.is_file():
                mcp_path = candidate
                break

    sandbox_backend = probe_host_sandbox()
    dimensions: list[MatrixDimension] = []

    # 1. sandbox_isolation
    si_criteria: list[MatrixCriterion] = []
    if sandbox_backend != "none":
        hs_status, hs_points = "pass", 10
        hs_detail = f"Host OS sandbox backend available: {sandbox_backend}"
        hs_rem = ""
    elif sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        hs_status, hs_points = "warn", 4
        hs_detail = "sandbox-exec exists on darwin but probe did not confirm isolation (nested sandbox?)"
        hs_rem = "ereme mcp-jail --require-sandbox --offline-net -- <server_cmd>"
    else:
        hs_status, hs_points = "fail", 0
        hs_detail = "No usable host OS sandbox backend detected"
        hs_rem = "ereme mcp-jail --require-sandbox --offline-net -- <server_cmd>"
    si_criteria.append(MatrixCriterion(
        "host_os_sandbox", "sandbox_isolation", "Host OS sandbox backend", hs_status,
        hs_points, 10, hs_detail, hs_rem,
    ))
    if repo_dir is None:
        si_criteria.append(MatrixCriterion(
            "repo_secret_hygiene", "sandbox_isolation", "Repository secret hygiene",
            "pass", 10, 10, "No repository target supplied; host-only secret hygiene check.", "",
        ))
    elif _repo_leaks_secrets(repo_dir):
        si_criteria.append(MatrixCriterion(
            "repo_secret_hygiene", "sandbox_isolation", "Repository secret hygiene",
            "fail", 0, 10, "Raw .env or private key file exposed without .gitignore protection",
            f"tenet audit {repo_dir} --os-sandbox require",
        ))
    else:
        si_criteria.append(MatrixCriterion(
            "repo_secret_hygiene", "sandbox_isolation", "Repository secret hygiene",
            "pass", 10, 10, "No exposed .env or private key files detected", "",
        ))
    dimensions.append(MatrixDimension(
        "sandbox_isolation", "Sandbox Isolation", True,
        sum(c.points for c in si_criteria), sum(c.max_points for c in si_criteria),
        _dimension_status(si_criteria), si_criteria,
    ))

    # 2. mcp_contract_safety
    if mcp_path is None:
        mcp_criteria = [
            MatrixCriterion("mcp_schema_valid", "mcp_contract_safety", "MCP schema validity", "na", 0, 12, "No MCP schema target supplied.", ""),
            MatrixCriterion("mcp_dangerous_params_constrained", "mcp_contract_safety", "Dangerous MCP params constrained", "na", 0, 8, "No MCP schema target supplied.", ""),
        ]
        dimensions.append(MatrixDimension("mcp_contract_safety", "MCP Contract Safety", False, 0, 0, "na", mcp_criteria))
    else:
        try:
            lint = lint_mcp_file(str(mcp_path))
        except OSError as exc:
            lint = McpLintReport(valid=False, tool_count=0, error_count=1, warning_count=0,
                                 errors=[McpLintIssue("io_error", "error", str(mcp_path), None, str(exc))], warnings=[])
        schema_ok = lint.error_count == 0 and lint.tool_count > 0
        mcp_criteria = [
            MatrixCriterion(
                "mcp_schema_valid", "mcp_contract_safety", "MCP schema validity",
                "pass" if schema_ok else "fail", 12 if schema_ok else 0, 12,
                f"errors={lint.error_count}, tools={lint.tool_count}",
                "" if schema_ok else f"meter mcp-lint {mcp_path} --strict",
            ),
            MatrixCriterion(
                "mcp_dangerous_params_constrained", "mcp_contract_safety", "Dangerous MCP params constrained",
                "pass" if lint.warning_count == 0 else "warn", 8 if lint.warning_count == 0 else 2, 8,
                f"warnings={lint.warning_count}",
                "" if lint.warning_count == 0 else f"meter mcp-lint {mcp_path} --strict && ereme mcp-jail --require-sandbox --offline-net -- <server_cmd>",
            ),
        ]
        dimensions.append(MatrixDimension(
            "mcp_contract_safety", "MCP Contract Safety", True,
            sum(c.points for c in mcp_criteria), 20, _dimension_status(mcp_criteria), mcp_criteria,
        ))

    # 3. disclosure_and_licensing
    if repo_dir is None:
        disc_criteria = [
            MatrixCriterion("security_disclosure_policy", "disclosure_and_licensing", "Security disclosure policy", "na", 0, 10, "No repository target supplied.", ""),
            MatrixCriterion("permissive_spdx_license", "disclosure_and_licensing", "Permissive SPDX license", "na", 0, 10, "No repository target supplied.", ""),
        ]
        dimensions.append(MatrixDimension("disclosure_and_licensing", "Disclosure and Licensing", False, 0, 0, "na", disc_criteria))
    else:
        try:
            scope = analyze_scope(str(repo_dir), offline=True)
        except (ValueError, OSError) as exc:
            scope = ScopeReport(
                target=str(repo_dir), source_kind="local_repo", active=True, pay_to_submit=False,
                pvr_enabled=None, spdx_license="UNKNOWN", permissive_spdx=False, has_security_md=False,
                has_security_txt=False, security_txt_expired=False, contacts=[], exclusions=[],
                max_bounty_usd=0, roi_score=0, zero_fee_eligible=False, paper_b_eligible=False,
                findings=[str(exc)],
            )
        base_ok = scope.has_security_md or (scope.has_security_txt and not scope.security_txt_expired)
        if base_ok and len(scope.contacts) > 0:
            sd_status, sd_points, sd_detail = "pass", 10, "Disclosure policy present with parsed contact"
            sd_rem = ""
        elif (scope.has_security_md or scope.has_security_txt) and len(scope.contacts) == 0 and not (
            scope.has_security_txt and scope.security_txt_expired and not scope.has_security_md
        ):
            sd_status, sd_points, sd_detail = "warn", 5, "Disclosure policy file exists but no contact was parsed"
            sd_rem = f"meter scope {repo_dir} --offline"
        else:
            sd_status, sd_points, sd_detail = "fail", 0, "Missing or expired security disclosure policy"
            sd_rem = f"meter scope {repo_dir} --offline"
        disc_criteria = [
            MatrixCriterion("security_disclosure_policy", "disclosure_and_licensing", "Security disclosure policy",
                            sd_status, sd_points, 10, sd_detail, sd_rem),
            MatrixCriterion(
                "permissive_spdx_license", "disclosure_and_licensing", "Permissive SPDX license",
                "pass" if scope.permissive_spdx else "fail", 10 if scope.permissive_spdx else 0, 10,
                f"SPDX={scope.spdx_license}",
                "" if scope.permissive_spdx else f"meter scope {repo_dir} --offline --require-permissive-spdx",
            ),
        ]
        dimensions.append(MatrixDimension(
            "disclosure_and_licensing", "Disclosure and Licensing", True,
            sum(c.points for c in disc_criteria), 20, _dimension_status(disc_criteria), disc_criteria,
        ))

    # 4. verification_hermeticity
    if repo_dir is None:
        ver_criteria = [
            MatrixCriterion("automated_test_suite", "verification_hermeticity", "Automated test suite", "na", 0, 10, "No repository target supplied.", ""),
            MatrixCriterion("reproducible_manifest", "verification_hermeticity", "Reproducible dependency manifest", "na", 0, 10, "No repository target supplied.", ""),
        ]
        dimensions.append(MatrixDimension("verification_hermeticity", "Verification Hermeticity", False, 0, 0, "na", ver_criteria))
    else:
        has_tests = _repo_has_tests(repo_dir)
        manifest_names = (
            "pyproject.toml", "uv.lock", "Cargo.lock", "Cargo.toml",
            "package-lock.json", "package.json", "go.mod", "go.sum",
        )
        has_manifest = any((repo_dir / name).is_file() for name in manifest_names)
        ver_criteria = [
            MatrixCriterion(
                "automated_test_suite", "verification_hermeticity", "Automated test suite",
                "pass" if has_tests else "fail", 10 if has_tests else 0, 10,
                "Test files detected" if has_tests else "No tests/ test files or conventional test files detected",
                "" if has_tests else f"ereme diff-test --repo {repo_dir} --patch fix.patch --require-sandbox",
            ),
            MatrixCriterion(
                "reproducible_manifest", "verification_hermeticity", "Reproducible dependency manifest",
                "pass" if has_manifest else "warn", 10 if has_manifest else 3, 10,
                "Dependency/lock manifest detected" if has_manifest else "No dependency or lock manifest detected",
                "" if has_manifest else "npx edere-eval check",
            ),
        ]
        dimensions.append(MatrixDimension(
            "verification_hermeticity", "Verification Hermeticity", True,
            sum(c.points for c in ver_criteria), 20, _dimension_status(ver_criteria), ver_criteria,
        ))

    # 5. web_agent_discoverability
    if web_report is None:
        web_criteria = [
            MatrixCriterion("web_surface_score", "web_agent_discoverability", "Web surface readiness score", "na", 0, 12, "No web target supplied.", ""),
            MatrixCriterion("web_zero_exposed_secrets", "web_agent_discoverability", "Zero exposed web secrets", "na", 0, 8, "No web target supplied.", ""),
        ]
        dimensions.append(MatrixDimension("web_agent_discoverability", "Web Agent Discoverability", False, 0, 0, "na", web_criteria))
    else:
        web_score = int(getattr(web_report, "score", 0) or 0)
        clamped = min(max(web_score, 0), 100)
        surface_points = round((clamped / 100.0) * 12)
        if web_score >= 80:
            surf_status, surf_rem = "pass", ""
        elif web_score >= 50:
            surf_status, surf_rem = "warn", f"meter scan {url_target or getattr(web_report, 'url', '<url>')} --check-deploy"
        else:
            surf_status, surf_rem = "fail", f"meter scan {url_target or getattr(web_report, 'url', '<url>')} --check-deploy"
        status_code = int(getattr(web_report, "status_code", 0) or 0)
        exposed = list(getattr(web_report, "exposed_paths", []) or [])
        blocked = list(getattr(web_report, "blocked_bots", []) or [])
        scan_url_value = url_target or getattr(web_report, "url", "<url>")
        if status_code == 200 and not exposed and not blocked:
            sec_status, sec_points, sec_detail, sec_rem = "pass", 8, "HTTP 200 with no exposed secrets or blocked AI bots", ""
        elif status_code == 200 and not exposed and blocked:
            sec_status, sec_points = "warn", 4
            sec_detail = f"AI bots blocked by robots.txt: {', '.join(blocked)}"
            sec_rem = f"meter scan {scan_url_value} --check-deploy --deny-exposed /.env --deny-exposed /.git/config"
        else:
            sec_status, sec_points = "fail", 0
            parts = []
            if status_code != 200:
                parts.append(f"HTTP {status_code}")
            if exposed:
                parts.append("exposed paths: " + ", ".join(exposed))
            sec_detail = "; ".join(parts) or "Web surface integrity check failed"
            sec_rem = f"meter scan {scan_url_value} --check-deploy --deny-exposed /.env --deny-exposed /.git/config"
        web_criteria = [
            MatrixCriterion("web_surface_score", "web_agent_discoverability", "Web surface readiness score",
                            surf_status, surface_points, 12, f"score={web_score}/100", surf_rem),
            MatrixCriterion("web_zero_exposed_secrets", "web_agent_discoverability", "Zero exposed web secrets",
                            sec_status, sec_points, 8, sec_detail, sec_rem),
        ]
        dimensions.append(MatrixDimension(
            "web_agent_discoverability", "Web Agent Discoverability", True,
            sum(c.points for c in web_criteria), 20, _dimension_status(web_criteria), web_criteria,
        ))

    earned = sum(d.score for d in dimensions if d.applicable)
    possible = sum(d.max_score for d in dimensions if d.applicable)
    overall_score = round((earned / possible) * 100) if possible > 0 else 0
    if overall_score >= 90:
        grade = "A"
    elif overall_score >= 80:
        grade = "B"
    elif overall_score >= 65:
        grade = "C"
    elif overall_score >= 50:
        grade = "D"
    else:
        grade = "F"

    remediation_commands: list[str] = []
    fail_count = 0
    warn_count = 0
    for dim in dimensions:
        for criterion in dim.criteria:
            if criterion.status == "fail":
                fail_count += 1
            elif criterion.status == "warn":
                warn_count += 1
            if criterion.status in ("fail", "warn") and criterion.remediation_cmd and criterion.remediation_cmd not in remediation_commands:
                remediation_commands.append(criterion.remediation_cmd)

    return MatrixReport(
        schema="meter.matrix.v1",
        overall_score=overall_score,
        grade=grade,
        sandbox_backend=sandbox_backend,
        repo_target=str(repo_dir) if repo_dir is not None else None,
        mcp_target=str(mcp_path) if mcp_path is not None else None,
        url_target=url_target or (getattr(web_report, "url", None) if web_report is not None else None),
        dimensions=dimensions,
        remediation_commands=remediation_commands,
        fail_count=fail_count,
        warn_count=warn_count,
    )
