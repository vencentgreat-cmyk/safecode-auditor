"""Scan orchestration service that reuses the existing SafeCode Auditor scanner.

Writes fetched files to a temporary directory and delegates to the
same scanning functions used by the CLI.  The CLI and GitHub Action
behavior remain unchanged.

Temporary filesystem paths are NEVER exposed in findings — every
location is mapped back to its repository-relative path before
the result is returned.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from typing import Any

from safecode_auditor.reporters.common import normalize_finding
from scanner.config_checker import scan_config_file
from scanner.firebase_analyzer import scan_firebase_file
from scanner.secret_sniffer import scan_file
from webapp.github_client import FetchedFile


def _is_firebase_rules(filename: str) -> bool:
    """Return True for files that should receive AST-level Firestore analysis.

    Restricted to Firestore rules files.  Storage rules and generic
    ``*.rules`` files with no recognised prefix are excluded.
    """
    lower = os.path.basename(filename).lower()
    if "storage" in lower:
        return False
    return lower in {
        "firestore.rules",
        "database.rules.json",
        "firebase.rules",
    } or lower.endswith(".firestore.rules")


@dataclass
class ScanResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    files_scanned: list[str] = field(default_factory=list)
    error: str | None = None
    by_severity: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )


def _sanitize_finding_paths(
    findings: list[dict[str, Any]],
    path_map: dict[str, str],
) -> None:
    """Replace every temporary filesystem path in finding locations with
    its corresponding repository-relative path."""
    for finding in findings:
        loc = finding.get("location")
        if not isinstance(loc, dict):
            continue
        file_value = loc.get("file", "")
        if file_value in path_map:
            loc["file"] = path_map[file_value]


def run_scan(fetched_files: list[FetchedFile]) -> ScanResult:
    """Run the SafeCode scanner against in-memory file contents.

    Writes files to a temporary directory so the existing
    file-based scanner functions can operate on them.  Findings
    are normalized through the same ``normalize_finding``
    pipeline used by the JSON reporter.

    Every finding location is rewritten to use the original
    repository-relative path — the temporary directory prefix
    never leaves this function.
    """
    result = ScanResult()

    if not fetched_files:
        result.error = "No Firebase files to scan."
        return result

    with tempfile.TemporaryDirectory(prefix="safecode_web_") as tmpdir:
        # Write every fetched file and record the temp→repo mapping.
        path_map: dict[str, str] = {}
        for ff in fetched_files:
            safe_path = ff.path.lstrip("/").replace("..", "_")
            full_path = os.path.join(tmpdir, safe_path)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            with open(full_path, "w", encoding="utf-8") as fh:
                fh.write(ff.content)
            path_map[full_path] = ff.path

        result.files_scanned = [ff.path for ff in fetched_files]

        # Run each module of the scanner just like the CLI does.
        raw_findings: list[Any] = []

        for fp in path_map:
            raw_findings.extend(scan_file(fp))
            raw_findings.extend(scan_config_file(fp))
            if _is_firebase_rules(fp):
                raw_findings.extend(scan_firebase_file(fp))

        # Normalize all findings to the unified JSON shape.
        for raw in raw_findings:
            normalized = normalize_finding(raw)
            result.findings.append(normalized)
            sev = normalized.get("severity", "LOW")
            if sev in result.by_severity:
                result.by_severity[sev] += 1

        # --- path sanitization (Fix 2) ---
        _sanitize_finding_paths(result.findings, path_map)

    return result


def filter_by_severity(findings: list[dict[str, Any]], threshold: str) -> list[dict[str, Any]]:
    """Return findings at or above *threshold* severity.

    ``threshold`` is one of ``"CRITICAL"``, ``"HIGH"``,
    ``"MEDIUM"``, or ``"LOW"`` (inherited unchanged from the
    CLI ``--fail-on`` convention).
    """
    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    if threshold.upper() not in order:
        return findings
    minimum = order[threshold.upper()]
    return [f for f in findings if order.get(f.get("severity", "LOW"), 0) >= minimum]


def passes_threshold(findings: list[dict[str, Any]], threshold: str) -> bool:
    """Return ``True`` when no finding meets or exceeds *threshold*."""
    filtered = filter_by_severity(findings, threshold)
    return len(filtered) == 0
