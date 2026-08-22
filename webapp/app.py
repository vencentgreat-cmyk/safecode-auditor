"""SafeCode Auditor Web MVP — FastAPI application.

Routes:
  GET  /          — serve the SPA frontend
  GET  /health    — liveness check
  POST /api/scan  — scan a public GitHub repository
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from safecode_auditor import __version__
from webapp.github_client import (
    RepoError,
    fetch_firebase_files,
    parse_github_url,
)
from webapp.scan_service import filter_by_severity, passes_threshold, run_scan

app = FastAPI(
    title="SafeCode Auditor",
    version=__version__,
    docs_url=None,
    redoc_url=None,
)

# ------------------------------------------------------------------ static files
_static_dir = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")


# ---------------------------------------------------------------------- routes
@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return (_static_dir / "index.html").read_text(encoding="utf-8")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/api/scan")
async def scan(request: Request) -> JSONResponse:
    """Accept a GitHub URL and severity threshold, run the scanner."""
    body = await request.json()
    url = (body.get("repo_url") or "").strip()
    threshold = (body.get("threshold") or "LOW").strip().upper()

    # ------------------------------------------------------------------ validate
    parsed = parse_github_url(url)
    if parsed is None:
        return JSONResponse(
            status_code=400,
            content={
                "ok": False,
                "error": "invalid_url",
                "detail": (
                    "Invalid repository URL. Expected format: " "https://github.com/{owner}/{repo}"
                ),
            },
        )
    owner, repo = parsed

    valid_thresholds = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    if threshold not in valid_thresholds:
        threshold = "LOW"

    # ------------------------------------------------------------------ fetch
    fetch_result = await fetch_firebase_files(owner, repo)
    if fetch_result.error is not None:
        status_map: dict[RepoError, int] = {
            RepoError.INVALID_URL: 400,
            RepoError.MISSING: 404,
            RepoError.PRIVATE: 403,
            RepoError.RATE_LIMITED: 429,
            RepoError.TIMEOUT: 504,
            RepoError.EMPTY: 200,
        }
        payload: dict[str, object] = {
            "ok": True if fetch_result.error == RepoError.EMPTY else False,
            "error": fetch_result.error.value,
            "detail": fetch_result.error_detail,
            "owner": owner,
            "repo": repo,
        }
        if fetch_result.error == RepoError.EMPTY:
            payload["findings"] = []
            payload["files_scanned"] = []
            payload["by_severity"] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            payload["pass"] = True
        return JSONResponse(
            status_code=status_map.get(fetch_result.error, 500),
            content=payload,
        )

    # ------------------------------------------------------------------- scan
    scan_result = run_scan(fetch_result.files)

    filtered_findings = filter_by_severity(scan_result.findings, threshold)
    passed = passes_threshold(filtered_findings, threshold)

    return JSONResponse(
        content={
            "ok": True,
            "owner": owner,
            "repo": repo,
            "files_scanned": scan_result.files_scanned,
            "by_severity": scan_result.by_severity,
            "findings": filtered_findings,
            "total_findings": len(scan_result.findings),
            "shown_findings": len(filtered_findings),
            "threshold": threshold,
            "pass": passed,
        },
    )
