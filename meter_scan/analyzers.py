"""Passive bug-bounty scope analyzer and static MCP schema linter."""
from __future__ import annotations
import base64, datetime, json, os, re, sys, urllib.error, urllib.parse, urllib.request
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
