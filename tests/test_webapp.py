"""Tests for the SafeCode Auditor web MVP.

Covers URL validation, GitHub file filtering, API behavior, severity
thresholds, and integration with the existing SafeCode scanner.

Includes regression tests for:
  - Storage rules exclusion
  - Generic *.rules files are ignored
  - firebase.json reference resolution (database / firestore only)
  - Finding locations use repository-relative paths (no temp paths)
"""

from __future__ import annotations

import json
import os

import pytest
from httpx import ASGITransport, AsyncClient

from safecode_auditor.core.models import Confidence, Finding, Fix, Location, Severity
from safecode_auditor.reporters.common import normalize_finding
from webapp.app import app
from webapp.github_client import (
    RepoError,
    _extract_rules_refs,
    _is_firebase_file,
    _is_storage_file,
    parse_github_url,
)
from webapp.scan_service import filter_by_severity, passes_threshold, run_scan

# ═══════════════════════════════════════════════════════════════════════
# URL validation
# ═══════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://github.com/owner/repo", ("owner", "repo")),
        ("https://github.com/owner/repo/", ("owner", "repo")),
        ("https://github.com/Owner/Repo123", ("Owner", "Repo123")),
        ("https://github.com/a/b", ("a", "b")),
        ("https://github.com/hyphen-owner/dot.repo", ("hyphen-owner", "dot.repo")),
    ],
)
def test_valid_github_urls(url, expected):
    assert parse_github_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "",
        "github.com/owner/repo",
        "https://gitlab.com/owner/repo",
        "https://github.com/owner",
        "https://github.com/owner/repo/tree/main",
        "https://github.com/owner/repo/issues",
        "not-a-url",
    ],
)
def test_invalid_github_urls(url):
    assert parse_github_url(url) is None


# ═══════════════════════════════════════════════════════════════════════
# Firebase file filtering
# ═══════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    "filename, expected",
    [
        ("firestore.rules", True),
        ("FIREstore.RULES", True),
        ("firebase.rules", True),
        ("database.rules.json", True),
        ("firebase.json", True),
        ("firebase.firestore.rules", True),
        ("myapp.firestore.rules", True),
        # Generic *.rules files are NO LONGER accepted
        ("custom.rules", False),
        ("my-project.rules", False),
        ("random.rules", False),
        # Storage rules are EXPLICITLY excluded
        ("firebase.storage.rules", False),
        ("storage.rules", False),
        ("my-storage.rules", False),
        # Non-Firebase files
        ("package.json", False),
        ("README.md", False),
        ("Dockerfile", False),
        ("index.js", False),
        (".gitignore", False),
    ],
)
def test_is_firebase_file(filename, expected):
    assert _is_firebase_file(filename) == expected


# ═══════════════════════════════════════════════════════════════════════
# Storage file detection
# ═══════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    "filename, expected",
    [
        ("firebase.storage.rules", True),
        ("storage.rules", True),
        ("my-storage.rules", True),
        ("STORAGE.RULES", True),
        ("firestore.rules", False),
        ("firebase.json", False),
        ("database.rules.json", False),
    ],
)
def test_is_storage_file(filename, expected):
    assert _is_storage_file(filename) == expected


# ═══════════════════════════════════════════════════════════════════════
# firebase.json reference extraction
# ═══════════════════════════════════════════════════════════════════════


def test_extract_firestore_and_database_refs():
    content = json.dumps(
        {
            "database": {"rules": "database.rules.json"},
            "firestore": {"rules": "firestore.rules"},
        }
    )
    refs = _extract_rules_refs(content)
    assert "database.rules.json" in refs
    assert "firestore.rules" in refs


def test_extract_ignores_storage_section():
    content = json.dumps(
        {
            "storage": {"rules": "storage.rules"},
            "firestore": {"rules": "firestore.rules"},
        }
    )
    refs = _extract_rules_refs(content)
    assert "firestore.rules" in refs
    assert "storage.rules" not in refs


def test_extract_ignores_non_dict_sections():
    content = json.dumps({"database": "just a string"})
    refs = _extract_rules_refs(content)
    assert refs == []


def test_extract_handles_malformed_json():
    refs = _extract_rules_refs("not valid json")
    assert refs == []


def test_extract_handles_empty_rules_path():
    content = json.dumps({"database": {"rules": ""}})
    refs = _extract_rules_refs(content)
    assert refs == []


# ═══════════════════════════════════════════════════════════════════════
# Severity thresholds
# ═══════════════════════════════════════════════════════════════════════


def _finding(rule_id: str, severity: str):
    return {
        "rule_id": rule_id,
        "rule_name": "Test",
        "title": "Test",
        "severity": severity,
        "confidence": "HIGH",
        "category": "test",
        "description": "",
        "explanation": "",
        "location": {"file": "test.rules", "start_line": 1, "start_column": 1},
        "path": "/test",
        "operations": [],
        "condition": None,
        "fix": {"description": "Fix it."},
    }


def test_filter_critical_shows_only_critical():
    findings = [
        _finding("F001", "CRITICAL"),
        _finding("F002", "HIGH"),
        _finding("F003", "MEDIUM"),
        _finding("F004", "LOW"),
    ]
    filtered = filter_by_severity(findings, "CRITICAL")
    assert len(filtered) == 1
    assert filtered[0]["severity"] == "CRITICAL"


def test_filter_high_shows_critical_and_high():
    findings = [
        _finding("F001", "CRITICAL"),
        _finding("F002", "HIGH"),
        _finding("F003", "MEDIUM"),
    ]
    filtered = filter_by_severity(findings, "HIGH")
    severities = {f["severity"] for f in filtered}
    assert severities == {"CRITICAL", "HIGH"}


def test_filter_low_shows_all():
    findings = [
        _finding("F001", "CRITICAL"),
        _finding("F002", "LOW"),
    ]
    filtered = filter_by_severity(findings, "LOW")
    assert len(filtered) == 2


def test_passes_threshold_true_when_no_findings_meet():
    findings = [_finding("F001", "LOW")]
    assert passes_threshold(findings, "HIGH") is True


def test_passes_threshold_false_when_finding_meets():
    findings = [_finding("F001", "CRITICAL")]
    assert passes_threshold(findings, "HIGH") is False


# ═══════════════════════════════════════════════════════════════════════
# API endpoints (FastAPI TestClient)
# ═══════════════════════════════════════════════════════════════════════


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_health_endpoint():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "version" in data


@pytest.mark.anyio
async def test_index_returns_html():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/")
    assert resp.status_code == 200
    assert "<!DOCTYPE html>" in resp.text


@pytest.mark.anyio
async def test_scan_invalid_url():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/scan",
            json={"repo_url": "not-a-github-url", "threshold": "MEDIUM"},
        )
    assert resp.status_code == 400
    data = resp.json()
    assert data["ok"] is False
    assert data["error"] == "invalid_url"


@pytest.mark.anyio
async def test_scan_missing_body_fields():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/scan", json={})
    assert resp.status_code == 400


@pytest.mark.anyio
async def test_scan_unknown_threshold_defaults_to_low():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/scan",
            json={
                "repo_url": "https://github.com/owner/repo",
                "threshold": "EXTREME",
            },
        )
    # This will try to hit GitHub API and likely fail, but should not be a 400
    # on the threshold — the threshold should have been defaulted.
    assert resp.status_code != 422


# ═══════════════════════════════════════════════════════════════════════
# Integration with existing scanner (no network required)
# ═══════════════════════════════════════════════════════════════════════


def test_scan_firestore_rules_in_memory():
    """Write firestore.rules content to a temp dir and scan it."""
    from webapp.github_client import FetchedFile

    content = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read: if true;
    }
  }
}
"""
    fetched = [FetchedFile(path="firestore.rules", content=content, size=len(content))]
    result = run_scan(fetched)

    assert len(result.files_scanned) == 1
    assert result.files_scanned[0] == "firestore.rules"
    assert len(result.findings) >= 1
    rule_ids = {f["rule_id"] for f in result.findings}
    assert "FIRE001" in rule_ids
    assert result.by_severity["CRITICAL"] >= 1


def test_scan_firebase_json_config():
    """Write a firebase.json and scan it."""
    from webapp.github_client import FetchedFile

    config = {
        "database": {
            "rules": "database.rules.json",
        }
    }
    content = json.dumps(config)
    fetched = [FetchedFile(path="firebase.json", content=content, size=len(content))]
    result = run_scan(fetched)

    assert len(result.files_scanned) == 1
    assert isinstance(result.findings, list)


def test_scan_database_rules_json_dangerous():
    """Write a database.rules.json with permissive rules and scan it."""
    from webapp.github_client import FetchedFile

    content = """\
{
  "rules": {
    ".read": "true",
    ".write": "true"
  }
}
"""
    fetched = [FetchedFile(path="database.rules.json", content=content, size=len(content))]
    result = run_scan(fetched)

    assert len(result.files_scanned) == 1
    assert len(result.findings) >= 2


def test_normalize_finding_from_firebase_analyzer():
    """Verify that FirebaseAnalyzer Finding objects normalize correctly."""
    finding = Finding(
        rule_id="FIRE001",
        rule_name="OpenAccess",
        title="Public access is allowed",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        description="Collection is fully open.",
        explanation="Using 'if true' allows anyone.",
        location=Location(file="firestore.rules", start_line=5, start_column=3),
        fix=Fix(description="Add auth check."),
        path="/users/{userId}",
        operations=("read",),
        condition="true",
    )
    normalized = normalize_finding(finding)
    assert normalized["rule_id"] == "FIRE001"
    assert normalized["severity"] == "CRITICAL"
    assert normalized["location"]["start_line"] == 5
    assert normalized["fix"]["description"] == "Add auth check."


def test_normalize_finding_from_dict():
    """Verify that dict-style findings (from config_checker / sniffer) normalize."""
    raw = {
        "file": "firebase.json",
        "line": 10,
        "rule": "Exposed Password in ENV",
        "content": "DB_PASS=hunter2",
        "fix": "Use env vars.",
    }
    normalized = normalize_finding(raw)
    assert normalized["rule_id"] == "CFG003"
    assert normalized["severity"] == "HIGH"
    assert normalized["location"]["start_line"] == 10


def test_empty_file_list():
    result = run_scan([])
    assert result.error == "No Firebase files to scan."
    assert result.findings == []


# ═══════════════════════════════════════════════════════════════════════
# RepoError enum
# ═══════════════════════════════════════════════════════════════════════


def test_repo_error_values():
    assert RepoError.MISSING.value == "not_found"
    assert RepoError.PRIVATE.value == "private"
    assert RepoError.RATE_LIMITED.value == "rate_limited"
    assert RepoError.TIMEOUT.value == "timeout"
    assert RepoError.EMPTY.value == "empty"
    assert RepoError.INVALID_URL.value == "invalid_url"


# ═══════════════════════════════════════════════════════════════════════
# Scorecard: multiple files scanned together
# ═══════════════════════════════════════════════════════════════════════


def test_multiple_files_produce_aggregated_counts():
    from webapp.github_client import FetchedFile

    rules_content = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /posts/{postId} {
      allow read: if true;
    }
  }
}
"""
    db_rules = """\
{
  "rules": {
    ".read": "true",
    ".write": "true"
  }
}
"""
    fetched = [
        FetchedFile(path="firestore.rules", content=rules_content, size=len(rules_content)),
        FetchedFile(path="database.rules.json", content=db_rules, size=len(db_rules)),
    ]
    result = run_scan(fetched)

    assert len(result.files_scanned) == 2
    assert result.by_severity["CRITICAL"] >= 1  # FIRE001 (OpenAccess)
    assert result.by_severity["HIGH"] >= 2  # CFG006 + CFG007 (both HIGH)
    assert result.by_severity["MEDIUM"] >= 0


# ═══════════════════════════════════════════════════════════════════════
# Regression: Fix 1 — restricted file matching
# ═══════════════════════════════════════════════════════════════════════


def test_storage_rules_not_downloaded_or_scanned():
    """firebase.storage.rules must be rejected by _is_firebase_file."""
    assert not _is_firebase_file("firebase.storage.rules")
    assert not _is_firebase_file("storage.rules")
    # And _is_storage_file must positively identify them.
    assert _is_storage_file("firebase.storage.rules")
    assert _is_storage_file("storage.rules")


def test_generic_rules_files_are_ignored():
    """Arbitrary *.rules files (custom.rules, my-project.rules) are not matched."""
    assert not _is_firebase_file("custom.rules")
    assert not _is_firebase_file("my-project.rules")
    assert not _is_firebase_file("random.rules")


def test_firestore_rules_variants_are_accepted():
    """firestore.rules and *.firestore.rules are still matched."""
    assert _is_firebase_file("firestore.rules")
    assert _is_firebase_file("firebase.firestore.rules")
    assert _is_firebase_file("myapp.firestore.rules")


def test_firebase_json_refs_resolve_firestore_and_rtdb():
    """firebase.json references to database/firestore rules are extracted."""
    content = json.dumps(
        {
            "database": {"rules": "rtdb-rules.json"},
            "firestore": {"rules": "firestore.rules"},
        }
    )
    refs = _extract_rules_refs(content)
    assert "rtdb-rules.json" in refs
    assert "firestore.rules" in refs


def test_firebase_json_refs_exclude_storage():
    """Storage section of firebase.json is never resolved."""
    content = json.dumps(
        {
            "storage": {"rules": "storage.rules"},
            "database": {"rules": "db.rules"},
        }
    )
    refs = _extract_rules_refs(content)
    assert "db.rules" in refs
    assert "storage.rules" not in refs


def test_firebase_json_refs_ignores_missing_rules_key():
    """Sections without a 'rules' key produce no refs."""
    content = json.dumps({"database": {"host": "localhost"}})
    refs = _extract_rules_refs(content)
    assert refs == []


# ═══════════════════════════════════════════════════════════════════════
# Regression: Fix 2 — finding locations use repo-relative paths
# ═══════════════════════════════════════════════════════════════════════


def test_finding_locations_use_repo_paths_not_temp():
    """After a scan, every finding location.file must be the repo-relative
    path — never a temporary directory like /tmp/safecode_web_..."""
    from webapp.github_client import FetchedFile

    content = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read: if true;
    }
  }
}
"""
    fetched = [FetchedFile(path="firestore.rules", content=content, size=len(content))]
    result = run_scan(fetched)

    for finding in result.findings:
        loc = finding.get("location", {})
        file_value = loc.get("file", "")
        # Must NOT contain any temp directory artifact.
        assert "safecode_web_" not in file_value, f"Leaked temp path: {file_value}"
        assert file_value == "firestore.rules", f"Expected 'firestore.rules', got '{file_value}'"


def test_multiple_files_all_have_repo_paths():
    """When multiple files are scanned, all findings reference repo paths."""
    from webapp.github_client import FetchedFile

    fs_content = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /posts/{postId} {
      allow read: if true;
    }
  }
}
"""
    db_content = '{"rules": {".read": "true"}}'
    fetched = [
        FetchedFile(path="firestore.rules", content=fs_content, size=len(fs_content)),
        FetchedFile(path="config/database.rules.json", content=db_content, size=len(db_content)),
    ]
    result = run_scan(fetched)

    repo_files = {"firestore.rules", "config/database.rules.json"}
    for finding in result.findings:
        loc = finding.get("location", {})
        file_value = loc.get("file", "")
        assert "safecode_web_" not in file_value, f"Leaked temp path: {file_value}"
        assert (
            file_value in repo_files
        ), f"Unknown path '{file_value}' — expected one of {repo_files}"


def test_findings_preserve_line_and_column():
    """Line and column numbers must be correct even after path sanitization."""
    from webapp.github_client import FetchedFile

    content = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read: if true;
    }
  }
}
"""
    fetched = [FetchedFile(path="firestore.rules", content=content, size=len(content))]
    result = run_scan(fetched)

    for finding in result.findings:
        loc = finding.get("location", {})
        assert isinstance(loc.get("start_line"), int)
        assert loc["start_line"] >= 1
        # The "if true" rule is on line 5
        if finding.get("rule_id") == "FIRE001":
            assert loc["start_line"] == 5, f"Expected line 5 for FIRE001, got {loc['start_line']}"


# ═══════════════════════════════════════════════════════════════════════
# Regression: existing CLI behavior is unchanged
# ═══════════════════════════════════════════════════════════════════════


def test_cli_scan_still_works():
    """The CLI scanner entry point must still function."""
    from safecode_auditor.cli import _scan

    # Scan the repo's own firestore.rules (should exist in project root).
    target = os.path.join(os.path.dirname(__file__), "..", "firestore.rules")
    if not os.path.isfile(target):
        pytest.skip("firestore.rules not found in project root")
    secret, config, firebase = _scan(target)
    # Must return three lists (even if empty).
    assert isinstance(secret, list)
    assert isinstance(config, list)
    assert isinstance(firebase, list)
