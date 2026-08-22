"""Regression tests for Firestore remediation correctness.

Covers the fixes applied in v0.3.1-correctness:

1. FIRE003 fix must not treat arbitrary wildcards (postId) as owner IDs.
2. FIRE004 fix must not invent owner fields when none exist.
3. Fix operations must match the original rule (write stays write).
4. A single allow statement must produce multiple rule-ids when
   appropriate (FIRE003 + FIRE004 simultaneously).
"""

from scanner.firebase_analyzer import FirebaseRuleAnalyzer

# ── Shared rules fixture ────────────────────────────────────────────────

_CORRECTNESS_RULES = """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /posts/{postId} {
      allow write: if request.auth != null;
    }
    match /config/settings {
      allow write: if request.auth.uid != null;
    }
  }
}
"""

# ── Helpers ─────────────────────────────────────────────────────────────


def _analyze(rules: str):
    return FirebaseRuleAnalyzer().analyze(rules)


def _findings_for_path(findings, path: str):
    return [f for f in findings if f.path == path]


def _fix_text(findings, path: str, rule_id: str) -> str:
    """Return the ``fix.description`` for *rule_id* at *path*."""
    for f in _findings_for_path(findings, path):
        if f.rule_id == rule_id:
            return f.fix.description
    return ""


# ── Test: FIRE003 on /posts/{postId} must NOT use postId as owner ──────


def test_fire003_fix_no_fake_owner_for_posts():
    """FIRE003 on /posts/{postId} must not suggest ``request.auth.uid == postId``."""
    findings = _analyze(_CORRECTNESS_RULES)
    fire003_fix = _fix_text(findings, "/posts/{postId}", "FIRE003")

    assert fire003_fix, "FIRE003 should fire for /posts/{postId}"
    assert (
        "request.auth.uid == postId" not in fire003_fix
    ), "FIRE003 fix must not treat arbitrary wildcard 'postId' as owner ID"


# ── Test: FIRE004 on /config/settings must not invent userId ────────────


def test_fire004_fix_no_fake_userid_for_config():
    """FIRE004 on /config/settings must not fabricate a userId."""
    findings = _analyze(_CORRECTNESS_RULES)
    fire004_fix = _fix_text(findings, "/config/settings", "FIRE004")

    assert fire004_fix, "FIRE004 should fire for /config/settings"

    # /config/settings has no wildcards at all, so the fix must NOT contain
    # any fictional identity variable.
    assert (
        "== userId" not in fire004_fix
    ), "FIRE004 fix must not invent 'userId' when path has no identity wildcard"
    # It should instead contain a generic placeholder.
    assert (
        "OWNER_FIELD" in fire004_fix or "TODO" in fire004_fix
    ), "FIRE004 fix should provide a generic placeholder when owner field is unknown"


# ── Test: operations preserved (write stays write, not read) ─────────────


def test_fixes_preserve_write_operation():
    """Fix suggestions must reference 'write', not 'read', for write rules."""
    findings = _analyze(_CORRECTNESS_RULES)

    for path, rule_id in [("/posts/{postId}", "FIRE003"), ("/config/settings", "FIRE004")]:
        fix = _fix_text(findings, path, rule_id)
        assert (
            "allow write:" in fix
        ), f"{rule_id} fix for {path} must preserve 'write', got: {fix!r}"
        assert (
            "allow read:" not in fix
        ), f"{rule_id} fix for {path} must not introduce 'read', got: {fix!r}"


# ── Test: /config/settings single rule produces both FIRE003 & FIRE004 ──


def test_config_settings_produces_both_fire003_and_fire004():
    """One allow statement on /config/settings must yield FIRE003 + FIRE004."""
    findings = _analyze(_CORRECTNESS_RULES)
    config_ids = {f.rule_id for f in _findings_for_path(findings, "/config/settings")}

    assert "FIRE003" in config_ids, "FIRE003 missing for /config/settings"
    assert "FIRE004" in config_ids, "FIRE004 missing for /config/settings"


# ── Regression: open-access still detected ──────────────────────────────


def test_open_access_still_detected():
    rules = """\
service cloud.firestore {
  match /databases/{database}/documents {
    match /public/{doc} {
      allow read: if true;
    }
  }
}
"""
    findings = _analyze(rules)
    ids = {f.rule_id for f in findings}
    assert "FIRE001" in ids


# ── Regression: owner-check rules remain safe ────────────────────────────


def test_owner_check_with_identity_wildcard_still_safe():
    rules = """\
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read: if request.auth.uid == userId;
    }
  }
}
"""
    findings = _analyze(rules)
    assert len(findings) == 0


# ── Identity wildcard: fix suggestion uses it ───────────────────────────


def test_identity_wildcard_used_in_fix():
    """When a path has a recognized identity wildcard, the fix should use it."""
    rules = """\
service cloud.firestore {
  match /databases/{database}/documents {
    match /profiles/{profileId} {
      allow write: if request.auth.uid != null;
    }
  }
}
"""
    findings = _analyze(rules)
    fire004_fix = _fix_text(findings, "/profiles/{profileId}", "FIRE004")

    assert fire004_fix
    assert "request.auth.uid == profileId" in fire004_fix


def test_uid_wildcard_used_in_weak_uid_fix():
    rules = """\
service cloud.firestore {
  match /databases/{database}/documents {
    match /items/{uid} {
      allow read: if request.auth.uid != null;
    }
  }
}
"""
    findings = _analyze(rules)
    fire004_fix = _fix_text(findings, "/items/{uid}", "FIRE004")

    assert fire004_fix
    assert "request.auth.uid == uid" in fire004_fix
