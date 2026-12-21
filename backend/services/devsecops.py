"""DevSecOps: real scans of this repository.

* Dependency vulnerabilities: pinned versions from backend/requirements.txt and
  aegis-dashboard/package-lock.json are checked against the public OSV.dev database.
* Secrets: every git-tracked text file is matched against common credential patterns.
  Matches are masked; the secret itself is never returned or stored.
* Git: current branch, uncommitted changes and recent commits.
"""
import fnmatch
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from sqlalchemy.orm import Session

from backend import models
from backend.services.timeutil import iso, utcnow

REPO_ROOT = Path(os.getenv("AEGIS_REPO_ROOT", Path(__file__).resolve().parents[2]))
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
HTTP_TIMEOUT_S = 20
MAX_FILE_BYTES = 1_000_000
SEVERITY_KEYS = ("critical", "high", "medium", "low", "unknown")
OSV_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}

JsonFetcher = Callable[[str, Optional[dict]], dict]


# --------------------------------------------------------------------------- manifests

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)")


def parse_requirements(text: str) -> list[dict]:
    """Pinned `name==version` lines only; ranges can't be checked against one version."""
    packages = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        m = _REQ_LINE.match(line)
        if m:
            packages.append({"ecosystem": "PyPI", "name": m.group(1).lower(), "version": m.group(2)})
    return packages


def parse_package_lock(text: str) -> list[dict]:
    data = json.loads(text)
    seen, packages = set(), []
    for path, meta in (data.get("packages") or {}).items():
        if not path or "node_modules/" not in path or not isinstance(meta, dict) or not meta.get("version"):
            continue
        if meta.get("link"):
            continue
        name = meta.get("name") or path.rsplit("node_modules/", 1)[1]
        key = (name, meta["version"])
        if key in seen:
            continue
        seen.add(key)
        packages.append({"ecosystem": "npm", "name": name, "version": meta["version"], "dev": bool(meta.get("dev"))})
    return packages


def collect_packages(root: Path = REPO_ROOT) -> tuple[list[dict], list[str]]:
    packages, manifests = [], []
    req = root / "backend" / "requirements.txt"
    if req.is_file():
        packages += parse_requirements(req.read_text(encoding="utf-8"))
        manifests.append("backend/requirements.txt")
    lock = root / "aegis-dashboard" / "package-lock.json"
    if lock.is_file():
        packages += parse_package_lock(lock.read_text(encoding="utf-8"))
        manifests.append("aegis-dashboard/package-lock.json")
    return packages, manifests


# --------------------------------------------------------------------------- OSV.dev

def http_json(url: str, body: Optional[dict] = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json", "User-Agent": "aegisai-devsecops"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_S) as resp:  # noqa: S310 - fixed https URLs
        return json.loads(resp.read().decode("utf-8"))


def osv_severity(vuln: dict) -> str:
    label = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(label, str) and label.upper() in OSV_SEVERITY:
        return OSV_SEVERITY[label.upper()]
    for affected in vuln.get("affected") or []:
        label = (affected.get("ecosystem_specific") or {}).get("severity")
        if isinstance(label, str) and label.upper() in OSV_SEVERITY:
            return OSV_SEVERITY[label.upper()]
    return "unknown"


def osv_fixed_versions(vuln: dict, package: dict) -> list[str]:
    fixed = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") != package["ecosystem"] or pkg.get("name", "").lower() != package["name"].lower():
            continue
        for rng in affected.get("ranges") or []:
            fixed += [e["fixed"] for e in rng.get("events") or [] if "fixed" in e]
    return sorted(set(fixed))


def osv_scan(packages: list[dict], fetch: Optional[JsonFetcher] = None) -> list[dict]:
    """Return one finding per (package, vulnerability)."""
    fetch = fetch or http_json  # looked up at call time so tests can replace it
    hits: list[tuple[dict, str]] = []
    for start in range(0, len(packages), 1000):
        chunk = packages[start:start + 1000]
        queries = [{"package": {"ecosystem": p["ecosystem"], "name": p["name"]}, "version": p["version"]} for p in chunk]
        response = fetch(OSV_BATCH_URL, {"queries": queries})
        for package, result in zip(chunk, response.get("results") or []):
            for vuln in result.get("vulns") or []:
                hits.append((package, vuln["id"]))

    details: dict[str, dict] = {}
    findings = []
    for package, vuln_id in hits:
        if vuln_id not in details:
            details[vuln_id] = fetch(OSV_VULN_URL.format(id=vuln_id), None)
        vuln = details[vuln_id]
        if vuln.get("withdrawn"):
            continue
        findings.append({
            "id": vuln_id,
            "aliases": [a for a in vuln.get("aliases") or [] if a.startswith("CVE-")][:3],
            "package": package["name"],
            "version": package["version"],
            "ecosystem": package["ecosystem"],
            "dev": package.get("dev", False),
            "severity": osv_severity(vuln),
            "summary": (vuln.get("summary") or vuln.get("details") or "")[:240],
            "fixed_in": osv_fixed_versions(vuln, package),
        })
    rank = {k: i for i, k in enumerate(SEVERITY_KEYS)}
    findings.sort(key=lambda f: (rank[f["severity"]], f["package"]))
    return findings


# --------------------------------------------------------------------------- secrets

SECRET_RULES = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_style_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("db_url_with_password", re.compile(r"\b[a-z][a-z0-9+]*://[^\s:/@'\"]+:(?P<secret>[^\s@/'\"]{6,})@[^\s'\"]+")),
    ("hardcoded_credential", re.compile(
        r"""(?i)\b[\w-]*(?:password|passwd|secret|api_?key|access_?token|auth_?token)[\w-]*["']?\s*[:=]\s*["'](?P<secret>[^"'\s]{8,})["']""")),
    ("env_credential", re.compile(r"^\s*[A-Z0-9_]*(?:PASSWORD|SECRET|API_KEY|TOKEN)[A-Z0-9_]*\s*=\s*(?P<secret>[^\s#'\"]{8,})\s*$")),
]

# Values that are obviously documentation, not real credentials
PLACEHOLDER = re.compile(r"(?i)replace|example|changeme|change-me|your[-_]|placeholder|dummy|xxxx|<[^>]+>|\$\{|\{\{")
ALLOW_PRAGMA = "aegis: allow-secret"
IGNORE_FILE = ".secretsignore"  # fnmatch patterns, one per line, for paths such as test fixtures


def mask(value: str) -> str:
    return value[:4] + "…" + f"({len(value)} chars)" if len(value) > 4 else "…"


def scan_text_for_secrets(path: str, text: str) -> list[dict]:
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if ALLOW_PRAGMA in line or len(line) > 2000:
            continue
        for rule, pattern in SECRET_RULES:
            m = pattern.search(line)
            if not m:
                continue
            value = m.groupdict().get("secret") or m.group(0)
            if PLACEHOLDER.search(value):
                continue
            findings.append({"file": path, "line": lineno, "rule": rule, "preview": mask(value)})
            break  # one finding per line is enough
    return findings


def git(args: list[str], root: Path = REPO_ROOT) -> Optional[str]:
    try:
        out = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=20, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout


def tracked_files(root: Path = REPO_ROOT) -> list[str]:
    out = git(["ls-files", "-z"], root)
    return [f for f in out.split("\0") if f] if out else []


def ignore_patterns(root: Path = REPO_ROOT) -> list[str]:
    path = root / IGNORE_FILE
    if not path.is_file():
        return []
    lines = (l.strip() for l in path.read_text(encoding="utf-8").splitlines())
    return [l for l in lines if l and not l.startswith("#")]


def secret_scan(root: Path = REPO_ROOT) -> tuple[list[dict], int]:
    findings, scanned = [], 0
    ignored = ignore_patterns(root)
    for rel in tracked_files(root):
        if any(fnmatch.fnmatch(rel, pat) for pat in ignored):
            continue
        path = root / rel
        try:
            if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:8000]:  # binary
            continue
        scanned += 1
        findings += scan_text_for_secrets(rel, raw.decode("utf-8", errors="replace"))
    return findings, scanned


# --------------------------------------------------------------------------- git

def git_info(root: Path = REPO_ROOT) -> dict:
    branch = (git(["rev-parse", "--abbrev-ref", "HEAD"], root) or "").strip() or None
    status = git(["status", "--porcelain"], root)
    log = git(["log", "-n", "10", "--pretty=format:%H%x1f%h%x1f%an%x1f%aI%x1f%s"], root) or ""
    commits = []
    for line in log.splitlines():
        parts = line.split("\x1f")
        if len(parts) == 5:
            commits.append({"hash": parts[0], "short": parts[1], "author": parts[2], "date": parts[3], "subject": parts[4]})
    return {
        "available": branch is not None,
        "branch": branch,
        "uncommitted_changes": len(status.splitlines()) if status is not None else None,
        "commits": commits,
    }


# --------------------------------------------------------------------------- scan runs

def run_scan(db: Session, user: Optional[models.User], fetch: Optional[JsonFetcher] = None) -> models.ScanRun:
    run = models.ScanRun(status="running", triggered_by=user.id if user else None)
    db.add(run)
    db.commit()

    packages, manifests = collect_packages()
    vulns, osv_error = [], None
    try:
        vulns = osv_scan(packages, fetch)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError) as exc:
        osv_error = f"OSV.dev lookup failed: {exc.__class__.__name__}: {str(exc)[:200]}"
    secrets, scanned_files = secret_scan()

    totals = {k: 0 for k in SEVERITY_KEYS}
    for v in vulns:
        totals[v["severity"]] += 1
    by_ecosystem: dict[str, int] = {}
    for p in packages:
        by_ecosystem[p["ecosystem"]] = by_ecosystem.get(p["ecosystem"], 0) + 1

    run.result = {
        "manifests": manifests,
        "dependencies": {"total": len(packages), "by_ecosystem": by_ecosystem},
        "vulnerabilities": vulns,
        "vulnerability_totals": totals,
        "osv_error": osv_error,
        "secrets": secrets,
        "scanned_files": scanned_files,
        "ignored_paths": ignore_patterns(),
    }
    run.status = "completed" if osv_error is None else "partial"
    run.error = osv_error
    run.finished_at = utcnow()
    db.commit()
    db.refresh(run)
    return run


def latest_scan(db: Session) -> Optional[models.ScanRun]:
    return (db.query(models.ScanRun).filter(models.ScanRun.status.in_(["completed", "partial"]))
            .order_by(models.ScanRun.started_at.desc()).first())


def scan_out(run: Optional[models.ScanRun]) -> Optional[dict]:
    if run is None:
        return None
    return {"id": run.id, "status": run.status, "started_at": iso(run.started_at), "finished_at": iso(run.finished_at),
            "error": run.error, **(run.result or {})}


def devsecops_overview(db: Session) -> dict:
    scan = scan_out(latest_scan(db))
    totals = scan["vulnerability_totals"] if scan else {k: 0 for k in SEVERITY_KEYS}
    return {
        "stats": {
            "dependencies": scan["dependencies"]["total"] if scan else None,
            "open_vulnerabilities": sum(totals.values()) if scan else None,
            "secrets_found": len(scan["secrets"]) if scan else None,
            "last_scan": scan["finished_at"] if scan else None,
        },
        "vulnerability_totals": totals,
        "scan": scan,
        "git": git_info(),
    }
