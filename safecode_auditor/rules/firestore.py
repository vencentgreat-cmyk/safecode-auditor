"""Canonical Firestore rule definitions and finding construction."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from safecode_auditor.core.models import (
    Confidence,
    Finding,
    Fix,
    Location,
    Severity,
)


@dataclass(frozen=True)
class RuleContext:
    file: str
    path: str
    wildcards: tuple[str, ...]
    operations: tuple[str, ...]
    condition: str | None
    condition_ast: Any
    offset: int
    line: int
    column: int
    ast_parsed: bool
    signals: dict[str, bool]


Predicate = Callable[[RuleContext], bool]


@dataclass(frozen=True)
class FirestoreRule:
    rule_id: str
    name: str
    title: str
    severity: Severity
    description: str
    explanation: str
    predicate: Predicate

    def evaluate(self, context: RuleContext) -> Finding | None:
        if not self.predicate(context):
            return None
        confidence = Confidence.HIGH if context.ast_parsed else Confidence.LOW
        if context.condition is None:
            confidence = Confidence.HIGH
        return Finding(
            rule_id=self.rule_id,
            rule_name=self.name,
            title=self.title,
            severity=self.severity,
            confidence=confidence,
            description=self.description,
            explanation=self.explanation,
            location=Location(
                file=context.file,
                start_line=context.line,
                start_column=context.column,
            ),
            fix=Fix(_fix_for(self.name, context.wildcards, context.operations)),
            path=context.path,
            operations=context.operations,
            condition=context.condition,
        )


def _is_open(context: RuleContext) -> bool:
    return context.condition is None or context.signals["literal_true"]


def _weak_uid(context: RuleContext) -> bool:
    return context.signals["has_weak_uid"] and not context.signals["has_owner"]


def _auth_no_owner(context: RuleContext) -> bool:
    return (
        context.signals["has_auth"]
        and not context.signals["has_owner"]
        and context.signals["is_user_path"]
        and not context.signals["has_custom_function"]
        and bool({"read", "get", "list"} & set(context.operations))
    )


def _write_no_validation(context: RuleContext) -> bool:
    return (
        bool({"write", "create", "update"} & set(context.operations))
        and context.signals["has_auth"]
        and not context.signals["has_custom_function"]
        and not context.signals["has_validation"]
    )


FIRESTORE_RULES = (
    FirestoreRule(
        "FIRE001",
        "OpenAccess",
        "Public access is allowed",
        Severity.CRITICAL,
        "Collection is fully open to the public, no authentication required.",
        "Using 'if true' allows anyone on the internet to read or write data without any credentials.",
        _is_open,
    ),
    FirestoreRule(
        "FIRE004",
        "WeakUidCheck",
        "UID existence is used as authorization",
        Severity.MEDIUM,
        "UID check uses != null instead of == userId.",
        "'request.auth.uid != null' only checks that a UID exists, not that it matches the resource owner. Any logged-in user passes this check.",
        _weak_uid,
    ),
    FirestoreRule(
        "FIRE002",
        "AuthButNoOwner",
        "Authenticated users are not restricted to owned data",
        Severity.HIGH,
        "Authentication is required but any logged-in user can access all other users' data.",
        "Checking 'request.auth != null' only verifies the user is logged in. It does NOT prevent user A from reading user B's private data.",
        _auth_no_owner,
    ),
    FirestoreRule(
        "FIRE003",
        "WriteWithoutValidation",
        "Writes are accepted without data validation",
        Severity.HIGH,
        "Write operation has no data validation.",
        "Allowing writes without validating request.resource.data means users can write any data structure, including malicious payloads.",
        _write_no_validation,
    ),
)


_IDENTITY_WILDCARDS = frozenset(
    {
        "uid",
        "userId",
        "ownerId",
        "accountId",
        "memberId",
        "profileId",
    }
)


def _identity_wildcard(wildcards: tuple[str, ...]) -> str | None:
    """Return the first wildcard that looks like an identity field, or None."""
    for w in wildcards:
        if w in _IDENTITY_WILDCARDS:
            return w
    return None


def _fix_for(
    name: str,
    wildcards: tuple[str, ...],
    operations: tuple[str, ...],
) -> str:
    op = _primary_operation(operations)
    owner_var = _identity_wildcard(wildcards)

    if name == "OpenAccess":
        return _fix_open_access(op, owner_var)
    if name == "AuthButNoOwner":
        return _fix_auth_no_owner(op, owner_var)
    if name == "WeakUidCheck":
        return _fix_weak_uid(op, owner_var)
    if name == "WriteWithoutValidation":
        return _fix_write_no_validation(op, owner_var)
    return "Review this rule manually."


def _primary_operation(operations: tuple[str, ...]) -> str:
    """Pick the most representative operation from the tuple."""
    if not operations:
        return "read"
    first = operations[0]
    if first == "write":
        return "write"
    if first in {"create", "update", "delete"}:
        return first
    if first in {"read", "get", "list"}:
        return "read"
    return first


def _fix_open_access(op: str, owner_var: str | None) -> str:
    owner_clause = _owner_clause(owner_var)
    return (
        "Replace 'if true' with an authentication check:\n"
        f"  allow {op}: if request.auth != null{owner_clause};"
    )


def _fix_auth_no_owner(op: str, owner_var: str | None) -> str:
    owner_clause = _owner_clause(owner_var)
    return (
        "Add owner check to bind the user to their own data:\n"
        "  // Current (vulnerable):  if request.auth != null\n"
        "  // Fixed:\n"
        f"  allow {op}: if request.auth != null{owner_clause};"
    )


def _fix_weak_uid(op: str, owner_var: str | None) -> str:
    if owner_var is None:
        return (
            "Replace '!= null' with an equality check against an owner field:\n"
            "  // Current (vulnerable):  if request.auth.uid != null\n"
            "  // Fixed — adjust the owner field to match your data model:\n"
            f"  allow {op}: if request.auth.uid == <OWNER_FIELD>;\n"
            "  // Common patterns:\n"
            "  //   request.auth.uid == resource.data.ownerId\n"
            "  //   request.auth.uid == resource.data.userId"
        )
    return (
        "Replace '!= null' with an equality check against the resource owner:\n"
        "  // Current (vulnerable):  if request.auth.uid != null\n"
        "  // Fixed:\n"
        f"  allow {op}: if request.auth.uid == {owner_var};"
    )


def _fix_write_no_validation(op: str, owner_var: str | None) -> str:
    owner_line = ""
    if owner_var is not None:
        owner_line = f"  allow {op}: if request.auth.uid == {owner_var}\n"
    return (
        "Add data validation to write rules to restrict accepted fields:\n"
        f"{owner_line}"
        f"  allow {op}: if request.resource.data.keys().hasOnly(['field1', 'field2']);\n"
        "  // Also consider: isString(), isNumber(), size() for individual fields."
    )


def _owner_clause(owner_var: str | None) -> str:
    """Build the '&& request.auth.uid == <var>' clause, or empty if unknown."""
    if owner_var is None:
        return (
            "\n"
            "  // TODO: determine the correct owner/admin condition for your data model\n"
            "  // e.g. && request.auth.uid == resource.data.ownerId"
        )
    return f" && request.auth.uid == {owner_var}"
