"""Stage 2 owned repository evidence retrieval.

This module is the boundary between the immutable fix4 Stage 0B context and
candidate-driven repository retrieval.  It deliberately derives dynamic
anchors from the PR diff inside Stage 2, runs the bounded repository scanner
against a private context copy, and formats the returned code evidence for
later reasoning stages.

Nothing in this module may mutate or extend the Stage 0B context pack.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable


REPOSITORY_FETCH_VERSION = "stage2-repository-fetch-v1"
REPOSITORY_EVIDENCE_VERSION = "stage2-repository-evidence-v1"

_STRUCTURAL_SEED_CALL_RE = re.compile(
    r"(?<![\w$])([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)
_STRUCTURAL_SEED_GUARD_RE = re.compile(
    r"(?:auth|allow|check|deny|ensure|guard|permit|permission|policy|"
    r"require|validate|verify)",
    re.IGNORECASE,
)
_STRUCTURAL_SEED_EVENT_RE = re.compile(
    r"(?:event|verified|verification|confirmed|created|deleted|updated)$",
    re.IGNORECASE,
)
_STRUCTURAL_SEED_CALL_STOPWORDS = {
    "catch",
    "class",
    "delete",
    "else",
    "for",
    "foreach",
    "function",
    "if",
    "match",
    "new",
    "return",
    "sizeof",
    "switch",
    "while",
}
_HUNK_HEADER_RE = re.compile(r"^@@[^@]*@@\s*(.+)$")
_HUNK_SYMBOL_PATTERNS = [
    re.compile(r"\bfunc\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(
        r"\b(?:pub(?:\([^)]*\))?\s+|pub\s+)?(?:(?:async|unsafe|const)\s+)*"
        r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]"
    ),
    re.compile(r"\b(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
    re.compile(r"\b(?:class|struct|interface|impl|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
]


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ordered_unique(values: Iterable[str], limit: int = 80) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw_value in values:
        value = str(raw_value or "").strip()
        key = value.casefold()
        if not value or key in seen:
            continue
        seen.add(key)
        result.append(value)
        if len(result) >= limit:
            break
    return result


def _extract_changed_symbols(diff_text: str, limit: int = 80) -> list[str]:
    hunk_symbols: list[str] = []
    for raw_line in diff_text.splitlines():
        match = _HUNK_HEADER_RE.match(raw_line)
        if not match:
            continue
        context = match.group(1).strip()
        for pattern in _HUNK_SYMBOL_PATTERNS:
            hit = pattern.search(context)
            if hit:
                hunk_symbols.append(hit.group(1))
                break

    symbol_patterns = [
        r"\bfunc\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\b(?:pub(?:\([^)]*\))?\s+|pub\s+)?(?:(?:async|unsafe|const)\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]",
        r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(",
        r"\bdef\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]",
        r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=",
        r"^\s*(?:public|private|protected|static|async|override|readonly|get|set\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(",
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*function\s*\(",
        (
            r"^\s*(?:public|private|protected|static|async|export\s+)*"
            r"[A-Za-z_][A-Za-z0-9_<>,\[\]\s*&:]*\s+"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
        ),
    ]
    compiled = [re.compile(pattern) for pattern in symbol_patterns]
    seen: set[str] = set()
    symbols: list[str] = []
    for symbol in hunk_symbols:
        if len(symbol) < 3 or symbol in seen:
            continue
        seen.add(symbol)
        symbols.append(symbol)
        if len(symbols) >= limit:
            return symbols
    for raw_line in diff_text.splitlines():
        if raw_line.startswith(("+++", "---", "diff --git", "index ")):
            continue
        if not raw_line.startswith(("+", " ", "-")):
            continue
        line = raw_line[1:]
        for pattern in compiled:
            match = pattern.search(line)
            if not match:
                continue
            symbol = match.group(1)
            if len(symbol) < 3 or symbol in seen:
                continue
            seen.add(symbol)
            symbols.append(symbol)
            if len(symbols) >= limit:
                return symbols
    return symbols


def extract_structural_seeds_from_diff(
    diff_text: str,
) -> dict[str, list[str]]:
    """Derive deterministic Stage 2 anchor roots from changed diff lines."""

    added_lines: list[str] = []
    removed_lines: list[str] = []
    for raw_line in diff_text.splitlines():
        if raw_line.startswith(("+++", "---")):
            continue
        if raw_line.startswith("+"):
            added_lines.append(raw_line[1:])
        elif raw_line.startswith("-"):
            removed_lines.append(raw_line[1:])

    changed_lines = [*added_lines, *removed_lines]
    changed_text = "\n".join(changed_lines)
    removed_text = "\n".join(removed_lines)
    changed_definitions = _ordered_unique(
        [
            *_extract_changed_symbols(diff_text),
            *_extract_changed_symbols("\n".join(f"+{line}" for line in changed_lines)),
        ],
        limit=40,
    )
    definition_keys = {item.casefold() for item in changed_definitions}

    def calls_from(text: str) -> list[str]:
        return _ordered_unique(
            match.group(1)
            for match in _STRUCTURAL_SEED_CALL_RE.finditer(text)
            if match.group(1).casefold() not in _STRUCTURAL_SEED_CALL_STOPWORDS
            and match.group(1).casefold() not in definition_keys
        )

    changed_calls = calls_from(changed_text)
    removed_calls = calls_from(removed_text)
    changed_symbols = _extract_changed_symbols(diff_text)
    changed_routes = _ordered_unique(
        match.group(1)
        for match in re.finditer(
            r"""["'](/[^"'{}\s]{2,})["']""",
            changed_text,
        )
    )

    request_fields: list[str] = []
    request_field_patterns = (
        (
            r"\b(?:req|request|body|query|params|headers)"
            r"\.([A-Za-z_][A-Za-z0-9_]*)"
        ),
        (
            r"""\b(?:req|request|body|query|params|headers)\s*"""
            r"""\[\s*["']([^"']+)["']"""
        ),
        r"""\b(?:get|header|query|param)\s*\(\s*["']([^"']+)["']""",
    )
    for pattern in request_field_patterns:
        request_fields.extend(
            re.findall(pattern, changed_text, re.IGNORECASE)
        )

    event_names = _ordered_unique(
        symbol
        for symbol in [*changed_symbols, *changed_calls]
        if _STRUCTURAL_SEED_EVENT_RE.search(symbol)
    )
    guard_calls = _ordered_unique(
        symbol
        for symbol in changed_calls
        if _STRUCTURAL_SEED_GUARD_RE.search(symbol)
    )
    return {
        "changed-call-targets": changed_calls[:40],
        "changed-definitions": changed_definitions[:40],
        "changed-symbols": changed_symbols[:80],
        "removed-call-targets": removed_calls[:40],
        "changed-routes": changed_routes[:24],
        "request-fields": _ordered_unique(request_fields, limit=40),
        "event-names": event_names[:40],
        "guard-calls": guard_calls[:40],
    }


def build_repository_fetch_context(
    diff_text: str,
    stage0b_context: dict[str, Any] | None,
    *,
    consumer_flow_evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the scanner's private input without changing Stage 0B."""

    fetch_context = copy.deepcopy(stage0b_context or {})
    derived_seeds = extract_structural_seeds_from_diff(diff_text)
    existing_seeds = (
        (stage0b_context or {}).get("structural_seeds")
        if isinstance((stage0b_context or {}).get("structural_seeds"), dict)
        else {}
    )
    structural_seeds: dict[str, list[str]] = {}
    for key in (
        "changed-call-targets",
        "changed-definitions",
        "changed-symbols",
        "removed-call-targets",
        "changed-routes",
        "request-fields",
        "event-names",
        "guard-calls",
    ):
        structural_seeds[key] = _ordered_unique(
            [
                *(derived_seeds.get(key, []) or []),
                *(existing_seeds.get(key, []) or []),
            ],
            limit=80,
        )
    structural_seeds["changed-definitions"] = _ordered_unique(
        [
            *((stage0b_context or {}).get("changed_enclosing_names", []) or []),
            *structural_seeds.get("changed-definitions", []),
        ],
        limit=40,
    )
    fetch_context["structural_seeds"] = structural_seeds
    fetch_context["structural_seed_version"] = (
        "stage2-diff-structural-seeds-v1"
    )
    if consumer_flow_evidence is not None:
        fetch_context["consumer_callees"] = copy.deepcopy(
            consumer_flow_evidence
        )
    return fetch_context


def execute_repository_fetch(
    profile: dict[str, Any],
    stage0b_context: dict[str, Any] | None,
    diff_text: str,
    repo_root: Path | None,
    config: Any,
    *,
    consumer_flow_evidence: list[dict[str, Any]] | None = None,
    executor: Callable[
        [dict[str, Any], dict[str, Any] | None, Path | None, Any],
        dict[str, Any],
    ]
    | None = None,
) -> dict[str, Any]:
    """Execute one candidate's bounded repository fetch inside Stage 2."""

    before_hash = _canonical_hash(stage0b_context or {})
    private_context = build_repository_fetch_context(
        diff_text,
        stage0b_context,
        consumer_flow_evidence=consumer_flow_evidence,
    )
    if executor is None:
        # Lazy import avoids a module cycle while the legacy scan primitives
        # are migrated behind this stable Stage 2 boundary.
        from stage2_retrieval import execute_loopback

        executor = execute_loopback
    result = executor(profile, private_context, repo_root, config)
    after_hash = _canonical_hash(stage0b_context or {})
    if after_hash != before_hash:
        raise RuntimeError(
            "Stage 2 repository fetch mutated the Stage 0B context pack"
        )
    result = dict(result)
    result["owner_stage"] = 2
    result["fetch_version"] = REPOSITORY_FETCH_VERSION
    result["seed_source"] = "pr_diff"
    result["stage0b_context_hash"] = before_hash
    result["stage0b_context_unchanged"] = True
    return result


def collect_repository_evidence(
    selected_profile_ids: Iterable[str],
    fetch_results: Iterable[dict[str, Any]],
    *,
    max_items: int = 12,
) -> list[dict[str, Any]]:
    """Collect code evidence for selected mechanisms without KB content."""

    selected = {str(item) for item in selected_profile_ids}
    evidence: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for fetch_result in fetch_results:
        profile_id = str(fetch_result.get("profile_id") or "")
        if profile_id not in selected:
            continue
        mechanism_id = profile_id.split(":", 1)[-1]
        for hit in fetch_result.get("hits", []) or []:
            if len(evidence) >= max_items:
                return evidence
            if (
                not isinstance(hit, dict)
                or hit.get("seed_only")
                or not hit.get("excerpt")
            ):
                continue
            path = str(hit.get("path") or "")
            anchor = str(hit.get("anchor") or "")
            relation = str(hit.get("relation") or "")
            excerpt = str(hit.get("excerpt") or "")
            key = (profile_id, path, anchor, relation)
            if key in seen:
                continue
            seen.add(key)
            evidence.append(
                {
                    "profile_id": profile_id,
                    "mechanism_id": mechanism_id,
                    "path": path,
                    "anchor": anchor,
                    "relation": relation,
                    "directive_types": hit.get("directive_types", []),
                    "linkage_reasons": hit.get("linkage_reasons", []),
                    "request_index": hit.get("request_index"),
                    "excerpt": excerpt,
                }
            )
    return evidence


def compact_repository_evidence_for_prompt(
    evidence: list[dict[str, Any]] | None,
    *,
    max_chars: int = 14000,
) -> str:
    """Format Stage 2 repository evidence as a separate prompt block."""

    if not evidence:
        return "Stage 2 repository evidence: none selected."

    rows: list[dict[str, Any]] = []
    used = 0
    for item in evidence:
        row = {
            "profile_id": item.get("profile_id"),
            "mechanism_id": item.get("mechanism_id"),
            "path": item.get("path"),
            "anchor": item.get("anchor"),
            "relation": item.get("relation"),
            "directive_types": item.get("directive_types", []),
            "linkage_reasons": item.get("linkage_reasons", []),
            "excerpt": str(item.get("excerpt") or "")[:2200],
        }
        size = len(json.dumps(row, ensure_ascii=False, indent=2)) + 4
        if rows and used + size > max_chars - 500:
            break
        rows.append(row)
        used += size

    document = {
        "version": REPOSITORY_EVIDENCE_VERSION,
        "purpose": (
            "Current-repository code evidence fetched by Stage 2 candidate "
            "directives. It is not KB content and is not proof by itself."
        ),
        "evidence": rows,
        "truncated": len(rows) < len(evidence),
    }
    text = (
        "Stage 2 repository evidence:\n"
        + json.dumps(document, ensure_ascii=False, indent=2)
    )
    return text[:max_chars]
