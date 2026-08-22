"""GitHub API client for fetching Firebase configuration files.

Fetches only Firebase configuration and rules files from public GitHub
repositories. Does not clone or execute any repository code.
"""

from __future__ import annotations

import base64
import json as _json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import httpx

# ---------------------------------------------------------------------------
# URL validation
# ---------------------------------------------------------------------------

_GITHUB_URL_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$")


class RepoError(Enum):
    INVALID_URL = "invalid_url"
    MISSING = "not_found"
    PRIVATE = "private"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    EMPTY = "empty"


@dataclass
class FetchedFile:
    path: str
    content: str
    size: int


@dataclass
class FetchResult:
    owner: str = ""
    repo: str = ""
    files: list[FetchedFile] = field(default_factory=list)
    error: RepoError | None = None
    error_detail: str = ""


# ---------------------------------------------------------------------------
# Firebase file matching — restricted to Firestore and Realtime Database
# ---------------------------------------------------------------------------

# Case-insensitive exact matches for known Firebase files.
_FIREBASE_EXPLICIT_FILES: frozenset[str] = frozenset(
    {
        "firebase.json",
        "firestore.rules",
        "database.rules.json",
        "firebase.rules",
    }
)

# Maximum values
MAX_FILES = 20
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB
REQUEST_TIMEOUT = 20.0  # seconds


def parse_github_url(url: str) -> tuple[str, str] | None:
    """Return (owner, repo) if the URL is a valid public GitHub repo URL."""
    m = _GITHUB_URL_RE.fullmatch(url.strip().rstrip("/"))
    if m is None:
        return None
    return m.group(1), m.group(2)


def _is_storage_file(filename: str) -> bool:
    """Return True if the filename refers to Firebase Storage rules."""
    lower = filename.lower()
    return "storage" in lower and (lower.endswith(".rules") or lower.endswith(".json"))


def _is_firebase_file(filename: str) -> bool:
    """Return True if *filename* is a Firestore or RTDB file.

    Allowed:
      - ``firebase.json``
      - ``firestore.rules``
      - ``*.firestore.rules`` (e.g. ``firebase.firestore.rules``)
      - ``database.rules.json``
      - ``firebase.rules``

    Explicitly rejected:
      - Storage rules (``*storage*.rules``)
      - Generic ``*.rules`` files with no recognised prefix
    """
    lower = filename.lower()
    if _is_storage_file(lower):
        return False
    if lower in _FIREBASE_EXPLICIT_FILES:
        return True
    if lower.endswith(".firestore.rules"):
        return True
    return False


# ---------------------------------------------------------------------------
# GitHub API client
# ---------------------------------------------------------------------------

_GITHUB_API = "https://api.github.com"


async def _github_get(
    client: httpx.AsyncClient, url: str, accept: str = "application/vnd.github.v3+json"
) -> httpx.Response:
    headers = {"Accept": accept, "User-Agent": "safecode-auditor-webapp"}
    return await client.get(url, headers=headers, timeout=REQUEST_TIMEOUT)


async def fetch_firebase_files(owner: str, repo: str) -> FetchResult:
    """Fetch all Firebase-related files from a GitHub repository.

    Uses the GitHub Contents API to list the repo root, walks
    directories recursively, and downloads only files matching
    Firebase naming conventions.  Also resolves rules file paths
    referenced by ``firebase.json`` (``database.rules`` and
    ``firestore.rules`` keys only — ``storage`` is excluded).
    Enforces file-count and file-size limits.
    """
    result = FetchResult(owner=owner, repo=repo)

    async with httpx.AsyncClient() as client:
        # Quick liveness check — also tells us if the repo exists or is private.
        repo_url = f"{_GITHUB_API}/repos/{owner}/{repo}"
        try:
            repo_resp = await _github_get(client, repo_url)
        except httpx.TimeoutException:
            result.error = RepoError.TIMEOUT
            result.error_detail = f"Timed out connecting to {repo_url}"
            return result

        if repo_resp.status_code == 404:
            result.error = RepoError.MISSING
            result.error_detail = f"Repository {owner}/{repo} not found."
            return result
        if repo_resp.status_code == 403:
            if "rate limit" in (repo_resp.text or "").lower():
                result.error = RepoError.RATE_LIMITED
                result.error_detail = "GitHub API rate limit exceeded. Try again later."
            else:
                result.error = RepoError.PRIVATE
                result.error_detail = f"Repository {owner}/{repo} is private or inaccessible."
            return result
        if repo_resp.status_code != 200:
            result.error = RepoError.MISSING
            result.error_detail = f"Unexpected response {repo_resp.status_code} for {owner}/{repo}."
            return result

        # Phase 1: walk the repo tree for explicitly-recognised files.
        await _walk_directory(client, owner, repo, "", result)

        # Phase 2: resolve referenced rules files from firebase.json.
        if result.error is None:
            await _resolve_firebase_json_refs(client, owner, repo, result)

    if result.error is None and not result.files:
        result.error = RepoError.EMPTY
        result.error_detail = f"No Firebase configuration or rules files found in {owner}/{repo}."

    return result


async def _walk_directory(
    client: httpx.AsyncClient,
    owner: str,
    repo: str,
    path: str,
    result: FetchResult,
) -> None:
    if len(result.files) >= MAX_FILES:
        return

    api_path = f"{_GITHUB_API}/repos/{owner}/{repo}/contents/{path}".rstrip("/")
    try:
        resp = await _github_get(client, api_path)
    except httpx.TimeoutException:
        result.error = RepoError.TIMEOUT
        result.error_detail = f"Timed out listing {path or 'root'}."
        return

    if resp.status_code != 200:
        return

    items: list[dict[str, Any]] = resp.json() if isinstance(resp.json(), list) else []

    dirs: list[str] = []
    file_items: list[dict[str, Any]] = []

    for item in items:
        if item.get("type") == "dir":
            dirs.append(item.get("name", ""))
        elif item.get("type") == "file":
            file_items.append(item)

    # Process files first — typical Firebase files are in the repo root.
    for item in file_items:
        if len(result.files) >= MAX_FILES:
            return
        name = item.get("name", "")
        if not _is_firebase_file(name):
            continue
        size = item.get("size", 0)
        if size > MAX_FILE_SIZE_BYTES:
            continue
        try:
            file_resp = await _github_get(client, item["url"])
        except httpx.TimeoutException:
            continue
        if file_resp.status_code != 200:
            continue
        body: dict[str, Any] = file_resp.json()
        encoded = body.get("content", "")
        try:
            decoded = base64.b64decode(encoded).decode("utf-8")
        except Exception:
            continue
        result.files.append(FetchedFile(path=item["path"], content=decoded, size=size))

    # Recurse into directories (breadth-first).
    for dir_name in dirs:
        if len(result.files) >= MAX_FILES:
            return
        sub_path = f"{path}/{dir_name}" if path else dir_name
        if dir_name.startswith("."):
            continue
        await _walk_directory(client, owner, repo, sub_path, result)


# ---------------------------------------------------------------------------
# firebase.json reference resolution
# ---------------------------------------------------------------------------


def _extract_rules_refs(firebase_json_content: str) -> list[str]:
    """Parse a ``firebase.json`` payload and return referenced rules paths.

    Only the ``database.rules`` and ``firestore.rules`` keys are
    honoured.  The ``storage`` section is deliberately excluded.
    """
    try:
        payload = _json.loads(firebase_json_content)
    except (_json.JSONDecodeError, ValueError):
        return []
    if not isinstance(payload, dict):
        return []
    refs: list[str] = []
    for section_key in ("database", "firestore"):
        section = payload.get(section_key)
        if not isinstance(section, dict):
            continue
        rules_path = section.get("rules")
        if not isinstance(rules_path, str) or not rules_path.strip():
            continue
        refs.append(rules_path.strip())
    return refs


async def _resolve_firebase_json_refs(
    client: httpx.AsyncClient,
    owner: str,
    repo: str,
    result: FetchResult,
) -> None:
    """Fetch rules files referenced by any fetched firebase.json."""
    for ff in result.files:
        if not ff.path.lower().endswith("firebase.json"):
            continue
        refs = _extract_rules_refs(ff.content)
        for ref_path in refs:
            if len(result.files) >= MAX_FILES:
                return
            # Already fetched?
            if any(f.path == ref_path for f in result.files):
                continue
            await _fetch_single_file(client, owner, repo, ref_path, result)


async def _fetch_single_file(
    client: httpx.AsyncClient,
    owner: str,
    repo: str,
    path: str,
    result: FetchResult,
) -> None:
    """Download a single file from the GitHub Contents API."""
    api_url = f"{_GITHUB_API}/repos/{owner}/{repo}/contents/{path}"
    try:
        resp = await _github_get(client, api_url)
    except httpx.TimeoutException:
        return
    if resp.status_code != 200:
        return
    body = resp.json()
    if isinstance(body, list):
        return  # directory, not a file
    name = body.get("name", "")
    if not _is_firebase_file(name):
        return
    size = body.get("size", 0)
    if size > MAX_FILE_SIZE_BYTES:
        return
    encoded = body.get("content", "")
    try:
        decoded = base64.b64decode(encoded).decode("utf-8")
    except Exception:
        return
    result.files.append(FetchedFile(path=body.get("path", path), content=decoded, size=size))
