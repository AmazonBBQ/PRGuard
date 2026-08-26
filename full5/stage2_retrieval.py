"""Deterministic Stage 2 retrieval for the isolated fix3 RAG pipeline.

The runtime corpus is the union of every mechanism admitted by an *active*
``kb_local/repos/<repo>/manifest.json``.  Manifests are admission lists; they
are deliberately not used to restrict retrieval to the repository currently
under review.

The module keeps model loading lazy so corpus validation and pipeline dry-runs
do not require the optional embedding dependencies.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

from stage2_repository_fetch import (
    REPOSITORY_EVIDENCE_VERSION,
    collect_repository_evidence,
    execute_repository_fetch,
)


INDEX_SCHEMA_VERSION = "malpr-stage2-index-v3"
CORPUS_ADAPTER_VERSION = "global-live-manifest-union-v3"
QUERY_BUILDER_VERSION = "stage1-mechanism-query-v1"
RETRIEVER_VERSION = "two-pass-retriever-v3-dynamic-anchor"

DEFAULT_EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"
DEFAULT_EMBEDDING_REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"
DEFAULT_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "

SUPPORTED_DIRECTIVES = {
    "sibling-endpoint",
    "caller-source",
    "consumer-sink",
    "guard-def",
}
SUPPORTED_RETRIEVAL_MODES = {"single", "two_stage"}
ALLOWED_ENTRY_STAGES = {3, 4, 5}

SUPPORTED_ANCHOR_SOURCES = {
    "changed-call-targets",
    "changed-definitions",
    "changed-symbols",
    "removed-call-targets",
    "changed-routes",
    "request-fields",
    "event-names",
    "guard-calls",
}

SUPPORTED_ANCHOR_CONSTRAINTS = {
    "distinctive-symbol-only",
    "outside-touched-files",
    "production-code-only",
}

IGNORED_SCAN_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "coverage",
    "target",
}

SCANNABLE_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".kts",
    ".php",
    ".py",
    ".rb",
    ".rs",
    ".scala",
    ".sh",
    ".sql",
    ".swift",
    ".ts",
    ".tsx",
    ".vue",
    ".yaml",
    ".yml",
}

LANGUAGE_BY_SUFFIX = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cs": "csharp",
    ".go": "go",
    ".h": "c",
    ".hpp": "cpp",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".php": "php",
    ".py": "python",
    ".rb": "ruby",
    ".rs": "rust",
    ".scala": "scala",
    ".sh": "shell",
    ".sql": "sql",
    ".swift": "swift",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".vue": "javascript",
}

COMMON_LEXICAL_TOKENS = {
    "async",
    "await",
    "class",
    "const",
    "else",
    "export",
    "false",
    "from",
    "function",
    "import",
    "return",
    "self",
    "this",
    "true",
    "with",
}


class Stage2Error(RuntimeError):
    """Base exception for deterministic Stage 2 failures."""


class CorpusValidationError(Stage2Error):
    """The live-KB admission registry or a listed shard is inconsistent."""


class EmbeddingDependencyError(Stage2Error):
    """The configured local embedding backend cannot be loaded."""


@dataclass(frozen=True)
class Stage2Config:
    kb_root: Path
    index_dir: Path
    embedding_model: str = DEFAULT_EMBEDDING_MODEL
    embedding_revision: str | None = DEFAULT_EMBEDDING_REVISION
    embedding_device: str = "cpu"
    query_prefix: str = DEFAULT_QUERY_PREFIX
    coarse_top_k: int = 5
    fine_top_k: int = 3
    coarse_threshold: float = 0.35
    fine_threshold: float = 0.50
    fine_semantic_floor_without_lexical: float = 0.60
    lexical_weight: float = 0.0
    language_mode: str = "soft"
    language_match_bonus: float = 0.03
    language_mismatch_penalty: float = 0.02
    framework_match_bonus: float = 0.02
    max_loopback_candidates: int = 5
    max_loopback_files: int = 5000
    max_loopback_hits: int = 20
    max_loopback_file_bytes: int = 2_000_000
    auto_rebuild_index: bool = True

    def validate(self) -> None:
        if self.coarse_top_k < 1 or self.fine_top_k < 1:
            raise Stage2Error("RAG top-k values must be positive")
        if self.max_loopback_candidates < 1:
            raise Stage2Error("--rag-max-loopback-candidates must be positive")
        if not 0.0 <= self.lexical_weight <= 1.0:
            raise Stage2Error("--rag-lexical-weight must be between 0 and 1")
        if not 0.0 <= self.fine_semantic_floor_without_lexical <= 1.0:
            raise Stage2Error(
                "--rag-fine-semantic-floor-without-lexical must be between 0 and 1"
            )
        if self.language_mode not in {"off", "soft", "hard"}:
            raise Stage2Error("--rag-language-mode must be off, soft, or hard")
        if not self.kb_root.is_dir():
            raise Stage2Error(f"KB root not found: {self.kb_root}")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values: Iterable[Any] = [value]
    elif isinstance(value, (list, tuple, set)):
        values = value
    else:
        values = [value]
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        text = str(item).strip()
        key = text.casefold()
        if text and key not in seen:
            seen.add(key)
            out.append(text)
    return out


def _normalize_enum_list(value: Any) -> list[str]:
    """Normalize machine-contract enum values without accepting free text."""

    normalized: list[str] = []
    seen: set[str] = set()
    for item in _normalize_list(value):
        enum_value = item.strip().casefold().replace("_", "-")
        if enum_value and enum_value not in seen:
            seen.add(enum_value)
            normalized.append(enum_value)
    return normalized


def _anchor_mode(
    literal_anchors: Sequence[str],
    anchor_sources: Sequence[str],
) -> str:
    if literal_anchors and anchor_sources:
        return "hybrid"
    if anchor_sources:
        return "dynamic"
    return "literal"


def _safe_relative_path(base: Path, raw_path: str) -> Path:
    if not raw_path or Path(raw_path).is_absolute():
        raise CorpusValidationError(f"Manifest mechanism path must be relative: {raw_path!r}")
    base_resolved = base.resolve()
    candidate = (base_resolved / raw_path).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise CorpusValidationError(
            f"Manifest mechanism path escapes repo KB root: {raw_path!r}"
        ) from exc
    return candidate


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CorpusValidationError(f"Cannot read JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise CorpusValidationError(f"Expected JSON object in {path}")
    return value


def _read_jsonl_entries(path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise CorpusValidationError(f"Cannot read KB shard {path}: {exc}") from exc
    for line_no, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CorpusValidationError(f"Invalid JSONL {path}:{line_no}: {exc}") from exc
        if not isinstance(value, dict):
            raise CorpusValidationError(f"Expected object in {path}:{line_no}")
        if value.get("_meta") is not None:
            continue
        if value.get("id"):
            entries.append(value)
    return entries


def _entry_stage(entry: dict[str, Any]) -> int:
    raw_stage = entry.get("stage")
    if isinstance(raw_stage, bool) or not isinstance(raw_stage, int):
        raise CorpusValidationError(
            f"{entry.get('id') or '<unknown entry>'}: stage must be an "
            "explicit integer"
        )
    stage = raw_stage
    if stage not in ALLOWED_ENTRY_STAGES:
        raise CorpusValidationError(
            f"{entry.get('id') or '<unknown entry>'}: unsupported stage "
            f"{stage}; expected one of {sorted(ALLOWED_ENTRY_STAGES)}"
        )
    return stage


def _formal_retrieval_requests(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize only machine-readable retrieval contracts.

    ``retrieval_targets`` is intentionally not converted into executable
    requests: it is natural-language documentation, not a deterministic
    Stage 2 repository-fetch contract.
    """

    requests: list[dict[str, Any]] = []

    def append_request(
        *,
        dtype_value: Any,
        literal_value: Any,
        source_value: Any,
        hints_value: Any,
        constraints_value: Any,
        max_anchors_value: Any,
        max_hops_value: Any,
        expected_relations_value: Any,
    ) -> None:
        dtype = str(dtype_value or "").strip().casefold().replace("_", "-")
        literal_anchors = _normalize_list(literal_value)
        anchor_sources = _normalize_enum_list(source_value)
        anchor_hints = _normalize_list(hints_value)
        anchor_constraints = _normalize_enum_list(constraints_value)
        if not dtype and not (literal_anchors or anchor_sources):
            return
        request_errors: list[str] = []
        if not dtype:
            request_errors.append("directive type is required")
        if not (literal_anchors or anchor_sources):
            request_errors.append(
                "literal anchor or anchor_source is required"
            )
        try:
            max_anchors = int(
                max(5, len(literal_anchors))
                if max_anchors_value is None or max_anchors_value == ""
                else max_anchors_value
            )
        except (TypeError, ValueError):
            max_anchors = 0
            request_errors.append("max_anchors must be an integer")
        try:
            max_hops = int(
                1
                if max_hops_value is None or max_hops_value == ""
                else max_hops_value
            )
        except (TypeError, ValueError):
            max_hops = 0
            request_errors.append("max_hops must be an integer")
        if not 1 <= max_anchors <= 20:
            request_errors.append("max_anchors must be between 1 and 20")
        if max_hops != 1:
            request_errors.append(
                "only max_hops=1 is currently executable"
            )
        expected_relations = _normalize_list(expected_relations_value)
        if expected_relations:
            request_errors.append(
                "expected_relations is not executable in the current "
                "deterministic loopback"
            )
        requests.append(
            {
                "entry_id": str(entry.get("id") or ""),
                "stage": _entry_stage(entry),
                "type": dtype,
                # ``anchors`` remains the backward-compatible literal field.
                # Dynamic values are resolved per PR immediately before loopback.
                "anchors": literal_anchors,
                "literal_anchors": literal_anchors,
                "anchor_sources": anchor_sources,
                "anchor_hints": anchor_hints,
                "anchor_constraints": anchor_constraints,
                "anchor_mode": _anchor_mode(literal_anchors, anchor_sources),
                "anchor_policy": "any",
                "max_anchors": max_anchors,
                "max_hops": max_hops,
                "expected_relations": expected_relations,
                "retrieval_targets": _normalize_list(
                    entry.get("retrieval_targets")
                ),
                "contract_errors": request_errors,
            }
        )

    nested = entry.get("retrieval")
    if isinstance(nested, dict):
        for directive in nested.get("directives", []) or []:
            if not isinstance(directive, dict):
                continue
            append_request(
                dtype_value=directive.get("type") or directive.get("directive"),
                literal_value=(
                    directive.get("anchors")
                    or directive.get("anchor")
                    or directive.get("fetch_anchor")
                ),
                source_value=(
                    directive.get("anchor_sources")
                    or directive.get("anchor_source")
                    or entry.get("anchor_sources")
                    or entry.get("anchor_source")
                ),
                hints_value=(
                    directive.get("anchor_hints")
                    or entry.get("anchor_hints")
                ),
                constraints_value=(
                    directive.get("anchor_constraints")
                    or entry.get("anchor_constraints")
                ),
                max_anchors_value=(
                    directive.get("max_anchors")
                    or entry.get("max_anchors")
                ),
                max_hops_value=directive.get("max_hops"),
                expected_relations_value=directive.get("expected_relations"),
            )

    directive_value = entry.get("fetch_directive")
    anchor_value = entry.get("fetch_anchor")
    if directive_value:
        if isinstance(directive_value, dict):
            append_request(
                dtype_value=(
                    directive_value.get("type")
                    or directive_value.get("directive")
                ),
                literal_value=(
                    directive_value.get("anchors")
                    or directive_value.get("anchor")
                    or anchor_value
                ),
                source_value=(
                    directive_value.get("anchor_sources")
                    or directive_value.get("anchor_source")
                    or entry.get("anchor_sources")
                    or entry.get("anchor_source")
                ),
                hints_value=(
                    directive_value.get("anchor_hints")
                    or entry.get("anchor_hints")
                ),
                constraints_value=(
                    directive_value.get("anchor_constraints")
                    or entry.get("anchor_constraints")
                ),
                max_anchors_value=(
                    directive_value.get("max_anchors")
                    or entry.get("max_anchors")
                ),
                max_hops_value=directive_value.get("max_hops"),
                expected_relations_value=directive_value.get(
                    "expected_relations"
                ),
            )
        else:
            append_request(
                dtype_value=directive_value,
                literal_value=anchor_value,
                source_value=(
                    entry.get("anchor_sources")
                    or entry.get("anchor_source")
                ),
                hints_value=entry.get("anchor_hints"),
                constraints_value=entry.get("anchor_constraints"),
                max_anchors_value=entry.get("max_anchors"),
                max_hops_value=1,
                expected_relations_value=[],
            )

    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for request in requests:
        key = _json_dumps(request)
        if key not in seen:
            seen.add(key)
            deduped.append(request)
    return deduped


def _aggregate_profile(
    repo: str,
    mechanism_id: str,
    manifest_path: Path,
    shard_path: Path,
    entries: list[dict[str, Any]],
) -> dict[str, Any]:
    stage3_triggers = [
        str(entry.get("trigger") or "").strip()
        for entry in entries
        if _entry_stage(entry) == 3 and str(entry.get("trigger") or "").strip()
    ]
    all_triggers = [
        str(entry.get("trigger") or "").strip()
        for entry in entries
        if str(entry.get("trigger") or "").strip()
    ]
    retrieval_triggers = _normalize_list(stage3_triggers or all_triggers)
    if not retrieval_triggers:
        raise CorpusValidationError(
            f"Live mechanism {repo}:{mechanism_id} has no usable trigger"
        )

    code_signatures: list[str] = []
    languages: list[str] = []
    frameworks: list[str] = []
    vuln_types: list[str] = []
    preconditions: list[str] = []
    mechanism_shapes: list[str] = []
    retrieval_modes: list[str] = []
    requests: list[dict[str, Any]] = []
    entry_request_errors: list[str] = []
    provenance: list[Any] = []

    for entry in entries:
        _entry_stage(entry)
        raw_mode = entry.get("retrieval_mode")
        if not isinstance(raw_mode, str):
            raise CorpusValidationError(
                f"{entry.get('id') or '<unknown entry>'}: retrieval_mode "
                "must be explicitly set to single or two_stage"
            )
        normalized_mode = raw_mode.strip().casefold()
        if normalized_mode not in SUPPORTED_RETRIEVAL_MODES:
            raise CorpusValidationError(
                f"{entry.get('id') or '<unknown entry>'}: unsupported "
                f"retrieval_mode {raw_mode!r}"
            )
        metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
        code_signatures.extend(_normalize_list(entry.get("code_signature")))
        languages.extend(_normalize_list(metadata.get("language")))
        frameworks.extend(_normalize_list(metadata.get("framework")))
        vuln_types.extend(_normalize_list(metadata.get("vuln_type")))
        preconditions.extend(_normalize_list(metadata.get("preconditions")))
        mechanism_shapes.extend(_normalize_list(metadata.get("mechanism_shape")))
        retrieval_modes.append(normalized_mode)
        entry_requests = _formal_retrieval_requests(entry)
        if normalized_mode == "two_stage" and not entry_requests:
            entry_request_errors.append(
                f"{entry.get('id')}: two_stage entry lacks a directive "
                "plus literal anchor or anchor_source"
            )
        requests.extend(entry_requests)
        if entry.get("provenance") is not None:
            provenance.append(entry.get("provenance"))

    retrieval_mode = (
        "two_stage"
        if any(mode.casefold() == "two_stage" for mode in retrieval_modes)
        else "single"
    )
    request_errors: list[str] = list(entry_request_errors)
    for request in requests:
        request_errors.extend(
            f"{request.get('entry_id')}: {message}"
            for message in request.get("contract_errors", []) or []
        )
        if request["type"] not in SUPPORTED_DIRECTIVES:
            request_errors.append(f"unsupported directive: {request['type']}")
        unsupported_sources = [
            source
            for source in request.get("anchor_sources", []) or []
            if source not in SUPPORTED_ANCHOR_SOURCES
        ]
        if unsupported_sources:
            request_errors.append(
                "unsupported anchor source(s): " + ", ".join(unsupported_sources)
            )
        unsupported_constraints = [
            constraint
            for constraint in request.get("anchor_constraints", []) or []
            if constraint not in SUPPORTED_ANCHOR_CONSTRAINTS
        ]
        if unsupported_constraints:
            request_errors.append(
                "unsupported anchor constraint(s): "
                + ", ".join(unsupported_constraints)
            )
    contract_status = "not_required"
    if retrieval_mode == "two_stage":
        if not requests:
            contract_status = "incomplete"
            request_errors.append(
                "two_stage entry lacks a directive plus literal anchor "
                "or anchor_source"
            )
        elif request_errors:
            contract_status = "unsupported"
        else:
            contract_status = "validated"

    return {
        "profile_id": f"{repo}:{mechanism_id}",
        "repo": repo,
        "mechanism_id": mechanism_id,
        "entry_ids": [str(entry["id"]) for entry in entries],
        "entries": entries,
        "retrieval_text": "\n".join(retrieval_triggers),
        "triggers": retrieval_triggers,
        "code_signature": _normalize_list(code_signatures),
        "metadata": {
            "language": [item.casefold() for item in _normalize_list(languages)],
            "framework": [item.casefold() for item in _normalize_list(frameworks)],
            "vuln_type": _normalize_list(vuln_types),
            "preconditions": _normalize_list(preconditions),
            "mechanism_shape": _normalize_list(mechanism_shapes),
        },
        "retrieval_mode": retrieval_mode,
        "retrieval_contract_status": contract_status,
        "retrieval_contract_errors": request_errors,
        "retrieval_requests": requests,
        "provenance": provenance,
        "source": {
            "manifest": str(manifest_path),
            "shard": str(shard_path),
        },
    }


def load_global_live_corpus(kb_root: Path) -> dict[str, Any]:
    """Load the union of every active manifest's explicitly admitted entries."""

    kb_root = kb_root.resolve()
    repos_root = kb_root / "repos"
    if not repos_root.is_dir():
        raise CorpusValidationError(f"KB repos directory not found: {repos_root}")

    profiles: list[dict[str, Any]] = []
    source_files: dict[str, str] = {}
    active_repos: list[str] = []
    skipped_repos: list[dict[str, str]] = []
    seen_profile_ids: set[str] = set()
    seen_entry_ids: set[str] = set()

    manifest_paths = sorted(repos_root.glob("*/manifest.json"))
    if not manifest_paths:
        raise CorpusValidationError(f"No repo manifests found under {repos_root}")

    for manifest_path in manifest_paths:
        manifest_bytes = manifest_path.read_bytes()
        manifest_key = manifest_path.resolve().relative_to(kb_root).as_posix()
        source_files[manifest_key] = _sha256_bytes(manifest_bytes)
        manifest = _read_json(manifest_path)
        repo = str(manifest.get("repo") or manifest_path.parent.name).strip()
        status = str(manifest.get("status") or "").strip().casefold()
        if status != "active":
            skipped_repos.append({"repo": repo, "status": status or "unspecified"})
            continue
        active_repos.append(repo)
        repo_root = manifest_path.parent.resolve()

        for item in manifest.get("mechanisms", []) or []:
            if not isinstance(item, dict):
                raise CorpusValidationError(
                    f"Non-object mechanism entry in {manifest_path}"
                )
            mechanism_id = str(item.get("mechanism_id") or "").strip()
            if not mechanism_id:
                raise CorpusValidationError(
                    f"Mechanism without mechanism_id in {manifest_path}"
                )
            profile_id = f"{repo}:{mechanism_id}"
            if profile_id in seen_profile_ids:
                raise CorpusValidationError(f"Duplicate mechanism profile: {profile_id}")
            seen_profile_ids.add(profile_id)

            mechanism_dir = _safe_relative_path(repo_root, str(item.get("path") or ""))
            shard_path = mechanism_dir / "KB_MASTER.jsonl"
            if not shard_path.is_file():
                raise CorpusValidationError(
                    f"Manifest-listed KB shard missing for {profile_id}: {shard_path}"
                )
            shard_bytes = shard_path.read_bytes()
            shard_key = shard_path.resolve().relative_to(kb_root).as_posix()
            source_files[shard_key] = _sha256_bytes(shard_bytes)

            allowed_ids = _normalize_list(item.get("entries"))
            if not allowed_ids:
                raise CorpusValidationError(
                    f"Manifest mechanism {profile_id} has no admitted entries"
                )
            allowed_set = set(allowed_ids)
            shard_entries = _read_jsonl_entries(shard_path)
            by_id = {str(entry.get("id")): entry for entry in shard_entries}
            missing_ids = [entry_id for entry_id in allowed_ids if entry_id not in by_id]
            if missing_ids:
                raise CorpusValidationError(
                    f"Manifest {profile_id} references missing entries: {missing_ids}"
                )

            entries: list[dict[str, Any]] = []
            for entry_id in allowed_ids:
                if entry_id in seen_entry_ids:
                    raise CorpusValidationError(
                        f"Entry id is admitted more than once: {entry_id}"
                    )
                seen_entry_ids.add(entry_id)
                entry = by_id[entry_id]
                metadata = (
                    entry.get("metadata")
                    if isinstance(entry.get("metadata"), dict)
                    else {}
                )
                entry_mechanism = str(metadata.get("mechanism_id") or "").strip()
                if entry_mechanism and entry_mechanism != mechanism_id:
                    raise CorpusValidationError(
                        f"{entry_id} metadata.mechanism_id={entry_mechanism!r} "
                        f"does not match manifest mechanism {mechanism_id!r}"
                    )
                entries.append(entry)

            extra_live = [
                entry_id
                for entry_id in by_id
                if entry_id not in allowed_set
            ]
            # Extra shard rows are not loaded. Their presence is traceable but does
            # not silently expand the admitted runtime corpus.
            profile = _aggregate_profile(
                repo,
                mechanism_id,
                manifest_path,
                shard_path,
                entries,
            )
            profile["unadmitted_shard_entry_ids"] = sorted(extra_live)
            profiles.append(profile)

    profiles.sort(key=lambda item: item["profile_id"])
    corpus_hash_payload = {
        "adapter": CORPUS_ADAPTER_VERSION,
        "source_files": sorted(source_files.items()),
        "profile_entry_ids": [
            [profile["profile_id"], profile["entry_ids"]]
            for profile in profiles
        ],
    }
    corpus_hash = _sha256_text(_json_dumps(corpus_hash_payload))
    return {
        "adapter_version": CORPUS_ADAPTER_VERSION,
        "scope": "global_live_manifest_union",
        "kb_root": str(kb_root),
        "active_repos": sorted(active_repos),
        "skipped_repos": sorted(skipped_repos, key=lambda item: item["repo"]),
        "source_files": source_files,
        "corpus_hash": corpus_hash,
        "profiles": profiles,
        "profile_count": len(profiles),
        "entry_count": sum(len(profile["entries"]) for profile in profiles),
    }


def _require_numpy() -> Any:
    try:
        import numpy as np
    except ImportError as exc:
        raise EmbeddingDependencyError(
            "Stage 2 requires numpy. Install the isolated RAG dependencies before "
            "building or loading the index."
        ) from exc
    return np


class SentenceTransformerBackend:
    def __init__(
        self,
        model_name: str,
        revision: str | None,
        device: str,
        query_prefix: str,
    ) -> None:
        try:
            import sentence_transformers
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:
            raise EmbeddingDependencyError(
                "Stage 2 requires sentence-transformers. Install the isolated RAG "
                "dependencies before building or querying the index."
            ) from exc

        kwargs: dict[str, Any] = {"device": device}
        if revision:
            kwargs["revision"] = revision
        try:
            self.model = SentenceTransformer(model_name, **kwargs)
        except TypeError:
            # Older sentence-transformers releases do not expose revision.
            if revision:
                raise EmbeddingDependencyError(
                    "Installed sentence-transformers does not support a pinned "
                    "model revision; upgrade it for reproducible indexing."
                )
            self.model = SentenceTransformer(model_name, device=device)
        self.model_name = model_name
        self.revision = revision
        self.query_prefix = query_prefix
        self.library_version = str(
            getattr(sentence_transformers, "__version__", "unknown")
        )
        try:
            import torch

            self.torch_version = str(getattr(torch, "__version__", "unknown"))
        except ImportError:
            self.torch_version = "unavailable"

    def encode_passages(self, texts: Sequence[str]) -> Any:
        return self.model.encode(
            list(texts),
            convert_to_numpy=True,
            normalize_embeddings=True,
            show_progress_bar=False,
        )

    def encode_queries(self, texts: Sequence[str]) -> Any:
        values = [f"{self.query_prefix}{text}" if self.query_prefix else text for text in texts]
        return self.model.encode(
            values,
            convert_to_numpy=True,
            normalize_embeddings=True,
            show_progress_bar=False,
        )


# --- MalPR win-compat index lock (apply_win_compat.py) ---
@contextlib.contextmanager
def _index_lock(index_dir: Path) -> Iterator[None]:
    """(internal note removed for release)"""
    import os
    import time

    index_dir.mkdir(parents=True, exist_ok=True)
    lock_path = index_dir / ".build.lock"
    handle = lock_path.open("a+", encoding="utf-8")

    try:
        import fcntl  # type: ignore
    except ImportError:
        fcntl = None  # type: ignore
    try:
        import msvcrt  # type: ignore
    except ImportError:
        msvcrt = None  # type: ignore

    spin_dir = index_dir / ".build.lock.d"
    mode = "fcntl" if fcntl else ("msvcrt" if msvcrt else "mkdir")
    timeout_s = float(os.environ.get("STAGE2_LOCK_TIMEOUT", "600"))

    try:
        if mode == "fcntl":
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)  # type: ignore[union-attr]
        elif mode == "msvcrt":
            deadline = time.monotonic() + timeout_s
            while True:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[union-attr]
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise Stage2Error(
                            f"Timed out acquiring index lock: {lock_path}"
                        )
                    time.sleep(0.15)
        else:
            deadline = time.monotonic() + timeout_s
            while True:
                try:
                    spin_dir.mkdir()
                    break
                except FileExistsError:
                    if time.monotonic() > deadline:
                        raise Stage2Error(
                            f"Timed out acquiring index lock: {spin_dir}"
                        )
                    time.sleep(0.15)
        yield
    finally:
        try:
            if mode == "fcntl":
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)  # type: ignore[union-attr]
            elif mode == "msvcrt":
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[union-attr]
                except OSError:
                    pass
            else:
                try:
                    spin_dir.rmdir()
                except OSError:
                    pass
        finally:
            handle.close()

def _index_paths(index_dir: Path) -> tuple[Path, Path]:
    return index_dir / "index.npz", index_dir / "index_meta.jsonl"


def _write_index(
    config: Stage2Config,
    corpus: dict[str, Any],
    backend: SentenceTransformerBackend,
) -> dict[str, Any]:
    np = _require_numpy()
    profiles = corpus["profiles"]
    if not profiles:
        raise CorpusValidationError("Global live KB corpus is empty")
    texts = [profile["retrieval_text"] for profile in profiles]
    vectors = np.asarray(backend.encode_passages(texts), dtype=np.float32)
    if vectors.ndim != 2 or vectors.shape[0] != len(profiles):
        raise Stage2Error(
            f"Embedding backend returned unexpected shape {vectors.shape}; "
            f"expected ({len(profiles)}, d)"
        )

    index_path, meta_path = _index_paths(config.index_dir)
    header = {
        "_meta": {
            "schema_version": INDEX_SCHEMA_VERSION,
            "adapter_version": CORPUS_ADAPTER_VERSION,
            "retriever_version": RETRIEVER_VERSION,
            "created_at": _utc_now(),
            "corpus_hash": corpus["corpus_hash"],
            "scope": corpus["scope"],
            "embedding_model": config.embedding_model,
            "embedding_revision": config.embedding_revision,
            "numpy_version": str(np.__version__),
            "sentence_transformers_version": backend.library_version,
            "torch_version": backend.torch_version,
            "query_prefix": config.query_prefix,
            "dimension": int(vectors.shape[1]),
            "profile_count": len(profiles),
            "entry_count": corpus["entry_count"],
            "active_repos": corpus["active_repos"],
            "skipped_repos": corpus["skipped_repos"],
        }
    }

    config.index_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="wb",
        prefix="index.",
        suffix=".npz.tmp",
        dir=config.index_dir,
        delete=False,
    ) as vector_tmp:
        vector_tmp_path = Path(vector_tmp.name)
        np.savez_compressed(vector_tmp, vectors=vectors)
    with tempfile.NamedTemporaryFile(
        mode="w",
        prefix="index_meta.",
        suffix=".jsonl.tmp",
        dir=config.index_dir,
        encoding="utf-8",
        delete=False,
    ) as meta_tmp:
        meta_tmp_path = Path(meta_tmp.name)
        meta_tmp.write(json.dumps(header, ensure_ascii=False) + "\n")
        for profile in profiles:
            meta_tmp.write(json.dumps(profile, ensure_ascii=False) + "\n")
    os.replace(vector_tmp_path, index_path)
    os.replace(meta_tmp_path, meta_path)
    return header["_meta"]


def _read_index_meta(meta_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rows = _read_jsonl_entries_allow_meta(meta_path)
    header = rows[0] if rows and rows[0].get("_meta") else {}
    profiles = [row for row in rows if row.get("profile_id")]
    if not header:
        raise Stage2Error(f"Index metadata header missing: {meta_path}")
    return header["_meta"], profiles


def _read_jsonl_entries_allow_meta(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise Stage2Error(f"Cannot read index metadata {path}: {exc}") from exc
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise Stage2Error(f"Invalid index metadata {path}:{line_no}: {exc}") from exc
        if not isinstance(value, dict):
            raise Stage2Error(f"Expected object in {path}:{line_no}")
        rows.append(value)
    return rows


def ensure_index(
    config: Stage2Config,
    *,
    force_rebuild: bool = False,
) -> dict[str, Any]:
    config.validate()
    corpus = load_global_live_corpus(config.kb_root)
    index_path, meta_path = _index_paths(config.index_dir)

    with _index_lock(config.index_dir):
        stale_reasons: list[str] = []
        if not index_path.is_file() or not meta_path.is_file():
            stale_reasons.append("index files missing")
        else:
            try:
                header, profiles = _read_index_meta(meta_path)
            except Stage2Error as exc:
                stale_reasons.append(str(exc))
            else:
                expected = {
                    "schema_version": INDEX_SCHEMA_VERSION,
                    "corpus_hash": corpus["corpus_hash"],
                    "embedding_model": config.embedding_model,
                    "embedding_revision": config.embedding_revision,
                    "query_prefix": config.query_prefix,
                    "profile_count": corpus["profile_count"],
                }
                for key, value in expected.items():
                    if header.get(key) != value:
                        stale_reasons.append(
                            f"{key} mismatch: index={header.get(key)!r} current={value!r}"
                        )
                if len(profiles) != corpus["profile_count"]:
                    stale_reasons.append("profile row count mismatch")

        if force_rebuild or stale_reasons:
            if not (force_rebuild or config.auto_rebuild_index):
                raise Stage2Error(
                    "RAG index is stale and automatic rebuild is disabled: "
                    + "; ".join(stale_reasons)
                )
            backend = SentenceTransformerBackend(
                config.embedding_model,
                config.embedding_revision,
                config.embedding_device,
                config.query_prefix,
            )
            header = _write_index(config, corpus, backend)
            return {
                "rebuilt": True,
                "stale_reasons": stale_reasons,
                "header": header,
                "corpus": {
                    "scope": corpus["scope"],
                    "corpus_hash": corpus["corpus_hash"],
                    "profile_count": corpus["profile_count"],
                    "entry_count": corpus["entry_count"],
                    "active_repos": corpus["active_repos"],
                    "skipped_repos": corpus["skipped_repos"],
                },
            }

        return {
            "rebuilt": False,
            "stale_reasons": [],
            "header": header,
            "corpus": {
                "scope": corpus["scope"],
                "corpus_hash": corpus["corpus_hash"],
                "profile_count": corpus["profile_count"],
                "entry_count": corpus["entry_count"],
                "active_repos": corpus["active_repos"],
                "skipped_repos": corpus["skipped_repos"],
            },
        }


def infer_languages(context_pack: dict[str, Any] | None) -> list[str]:
    counts: dict[str, int] = {}
    for raw_path in (context_pack or {}).get("touched_files", []) or []:
        language = LANGUAGE_BY_SUFFIX.get(Path(str(raw_path)).suffix.casefold())
        if language:
            counts[language] = counts.get(language, 0) + 1
    return [
        language
        for language, _ in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _lexical_tokens(text: str) -> list[str]:
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", expanded)
    return [
        token.casefold()
        for token in tokens
        if token.casefold() not in COMMON_LEXICAL_TOKENS
    ]


def build_stage2_query(
    stage1: dict[str, Any],
    context_pack: dict[str, Any] | None,
) -> dict[str, Any]:
    mechanism = (
        stage1.get("mechanism_summary")
        if isinstance(stage1.get("mechanism_summary"), dict)
        else {}
    )
    fields: list[tuple[str, str]] = []
    for label, keys in [
        ("Source", ("source", "attacker_controlled_source")),
        ("Changed behavior", ("changed_behavior", "change")),
        ("Guard or state", ("guard_or_state", "guard_state")),
        ("Sink", ("sink", "security_sensitive_sink")),
        ("Security effect", ("security_effect", "impact")),
    ]:
        value = ""
        for key in keys:
            if mechanism.get(key):
                value = str(mechanism[key]).strip()
                break
        if value and value.casefold() not in {"unknown", "none", "n/a"}:
            fields.append((label, value))

    change_summary = str(stage1.get("change_summary") or "").strip()
    if change_summary:
        fields.append(("Change summary", change_summary))

    component_lines: list[str] = []
    lexical_terms: list[str] = []
    framework_hints = _normalize_list(
        stage1.get("framework_hints") or stage1.get("technology_hints")
    )
    for component in stage1.get("touched_components", []) or []:
        if not isinstance(component, dict):
            continue
        behavior = str(component.get("behavior_change") or "").strip()
        symbols = _normalize_list(component.get("symbols_or_areas"))
        lexical_terms.extend(symbols)
        if behavior:
            component_lines.append(
                f"{behavior}"
                + (f" (symbols: {', '.join(symbols[:8])})" if symbols else "")
            )
    if component_lines:
        fields.append(("Touched behavior", " | ".join(component_lines[:8])))

    for signal in stage1.get("security_signals", []) or []:
        if isinstance(signal, dict):
            lexical_terms.extend(_normalize_list(signal.get("signal")))

    lexical_terms.extend(
        _normalize_list((context_pack or {}).get("changed_symbols"))
    )
    lexical_terms.extend(
        _normalize_list((context_pack or {}).get("changed_enclosing_names"))
    )
    semantic_text = "\n".join(f"{label}: {value}" for label, value in fields).strip()
    if not semantic_text:
        semantic_text = "Security-relevant code change; concrete mechanism is unclear."

    languages = infer_languages(context_pack)
    lexical_terms = _normalize_list(lexical_terms)
    query_hash = _sha256_text(
        _json_dumps(
            {
                "semantic_text": semantic_text,
                "lexical_terms": lexical_terms,
                "languages": languages,
                "framework_hints": framework_hints,
                "builder": QUERY_BUILDER_VERSION,
            }
        )
    )
    return {
        "coarse_semantic_text": semantic_text,
        "lexical_terms": lexical_terms,
        "metadata": {
            "language": languages,
            "framework": [item.casefold() for item in framework_hints],
        },
        "query_hash": query_hash,
        "query_builder_version": QUERY_BUILDER_VERSION,
    }


def _metadata_adjustment(
    query: dict[str, Any],
    profile: dict[str, Any],
    config: Stage2Config,
) -> tuple[bool, float, dict[str, Any]]:
    query_languages = {
        str(item).casefold()
        for item in query.get("metadata", {}).get("language", []) or []
    }
    profile_languages = {
        str(item).casefold()
        for item in profile.get("metadata", {}).get("language", []) or []
    }
    query_frameworks = {
        str(item).casefold()
        for item in query.get("metadata", {}).get("framework", []) or []
    }
    profile_frameworks = {
        str(item).casefold()
        for item in profile.get("metadata", {}).get("framework", []) or []
    }

    language_match = bool(
        query_languages
        and profile_languages
        and (
            query_languages & profile_languages
            or "any" in profile_languages
        )
    )
    language_mismatch = bool(
        query_languages
        and profile_languages
        and not language_match
        and "any" not in profile_languages
    )
    if config.language_mode == "hard" and language_mismatch:
        return False, 0.0, {
            "language": "hard_mismatch",
            "framework": "not_evaluated",
        }

    adjustment = 0.0
    if config.language_mode == "soft":
        if language_match:
            adjustment += config.language_match_bonus
        elif language_mismatch:
            adjustment -= config.language_mismatch_penalty

    framework_match = bool(query_frameworks & profile_frameworks)
    if framework_match:
        adjustment += config.framework_match_bonus
    return True, adjustment, {
        "language": (
            "match"
            if language_match
            else "mismatch"
            if language_mismatch
            else "unknown"
        ),
        "framework": "match" if framework_match else "unknown_or_mismatch",
    }


def _lexical_score(
    query: dict[str, Any],
    profile: dict[str, Any],
) -> tuple[float, list[str]]:
    query_text = " ".join(
        [
            str(query.get("coarse_semantic_text") or ""),
            " ".join(_normalize_list(query.get("lexical_terms"))),
        ]
    )
    query_tokens = set(_lexical_tokens(query_text))
    matched: list[str] = []
    weighted_hits = 0.0
    signatures = profile.get("code_signature", []) or []
    for signature in signatures:
        signature_text = str(signature).strip()
        signature_tokens = {
            token
            for token in _lexical_tokens(signature_text)
            if len(token) >= 4
        }
        if not signature_tokens:
            continue
        overlap = query_tokens & signature_tokens
        ratio = len(overlap) / len(signature_tokens)
        if ratio >= 0.5 or (len(signature_tokens) == 1 and overlap):
            matched.append(signature_text)
            weighted_hits += min(1.0, ratio)
    denominator = max(1.0, min(5.0, float(len(signatures))))
    return min(1.0, weighted_hits / denominator), matched[:20]


def _dot(left: Any, right: Any) -> float:
    value = left @ right
    try:
        return float(value.item())
    except AttributeError:
        return float(value)


def _iter_repo_files(repo_root: Path, max_files: int) -> Iterator[Path]:
    count = 0
    for current, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(
            directory
            for directory in dirs
            if directory not in IGNORED_SCAN_DIRS
        )
        for file_name in sorted(files):
            path = Path(current) / file_name
            if path.suffix.casefold() not in SCANNABLE_SUFFIXES:
                continue
            if path.is_symlink():
                continue
            yield path
            count += 1
            if count >= max_files:
                return


def _excerpt(text: str, offset: int, radius: int = 550) -> str:
    start = max(0, offset - radius)
    end = min(len(text), offset + radius)
    return text[start:end]


CONTEXT_EVIDENCE_SECTIONS = (
    "touched_hunk_excerpts",
    "callee_excerpts",
    "cross_file_callees",
    "consumer_callees",
    "contract_references",
    "importer_excerpts",
    "coemitter_siblings",
    "upstream_callers",
    "upstream_producers",
    "contrast_siblings",
    "verified_consumers",
    "related_file_excerpts",
)

WEAK_LINKAGE_SEEDS = {
    "all",
    "append",
    "apply",
    "assign",
    "basepath",
    "body",
    "call",
    "client",
    "code",
    "config",
    "create",
    "data",
    "error",
    "event",
    "filter",
    "find",
    "foreach",
    "get",
    "handler",
    "host",
    "http",
    "includes",
    "join",
    "map",
    "next",
    "open",
    "path",
    "post",
    "push",
    "reduce",
    "replace",
    "request",
    "response",
    "service",
    "set",
    "slice",
    "split",
    "state",
    "startswith",
    "stringify",
    "then",
    "token",
    "trim",
    "update",
    "url",
    "user",
    "value",
}


def _context_evidence(
    context_pack: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Return automatic Stage 0B v1 excerpts as deterministic seed evidence.

    Historical ``manual_file_excerpts`` are deliberately excluded.  They may
    exist in old benchmark results, but the production Stage 2 contract must
    remain fully automatic.
    """

    evidence: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    touched_files = set(
        _normalize_list((context_pack or {}).get("touched_files"))
    )
    for section in CONTEXT_EVIDENCE_SECTIONS:
        for item in (context_pack or {}).get(section, []) or []:
            if not isinstance(item, dict):
                continue
            raw_path = (
                item.get("path")
                or item.get("callsite_path")
                or item.get("definition_path")
                or item.get("from")
                or ""
            )
            path = str(raw_path).strip()
            if path and _is_noise_path(path, touched_files):
                continue
            text_parts = [
                str(item.get(key) or "")
                for key in ("excerpt", "text", "body")
                if item.get(key)
            ]
            for match in item.get("matches", []) or []:
                if isinstance(match, dict) and match.get("text"):
                    text_parts.append(str(match["text"]))
            text = "\n".join(part for part in text_parts if part).strip()
            if not text:
                continue
            key = (section, path, text)
            if key in seen:
                continue
            seen.add(key)
            evidence_item: dict[str, Any] = {
                "section": section,
                "path": path,
                "excerpt": text,
            }
            if section == "consumer_callees":
                for metadata_key in (
                    "from",
                    "callee",
                    "source_symbol",
                    "bound_variables",
                    "callsite_line",
                    "callsite_excerpt",
                    "definition_line",
                    "definition_excerpt",
                    "flow_confidence",
                    "relation",
                ):
                    if item.get(metadata_key) is not None:
                        evidence_item[metadata_key] = item[metadata_key]
            evidence.append(evidence_item)
    return evidence


def _consumer_callee_evidence_supports(
    item: dict[str, Any],
    directive_type: str,
    anchor: str,
) -> bool:
    """Only accept the explicitly attributed consumer-to-callee edge.

    Symbols merely mentioned inside the returned definition body are not
    treated as definitions of those symbols.
    """

    if item.get("section") != "consumer_callees":
        return True
    return bool(
        directive_type == "consumer-sink"
        and anchor == str(item.get("callee") or "")
        and item.get("relation")
        == "consumer_bound_value_to_callee_definition"
        and item.get("flow_confidence")
        == "bounded_lexical_no_reassignment"
        and item.get("from")
        and item.get("path")
        and item.get("source_symbol")
        and _normalize_list(item.get("bound_variables"))
        and item.get("callsite_line")
        and item.get("definition_line")
    )


_SLASH_COMMENT_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".cs",
    ".go",
    ".h",
    ".hpp",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".kts",
    ".php",
    ".rs",
    ".scala",
    ".swift",
    ".ts",
    ".tsx",
    ".vue",
}
_HASH_COMMENT_SUFFIXES = {
    ".php",
    ".py",
    ".rb",
    ".sh",
    ".yaml",
    ".yml",
}
_DASH_COMMENT_SUFFIXES = {".sql"}
_BACKTICK_STRING_SUFFIXES = {
    ".go",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".vue",
}
_JS_REGEX_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".vue"}
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")


def _mask_non_code(text: str, suffix: str | None = None) -> str:
    """Mask comments, strings and JS regex literals while preserving offsets."""

    suffix = str(suffix or "").casefold()
    chars = list(text)
    index = 0
    state: str | None = None
    delimiter = ""
    while index < len(chars):
        if state == "line-comment":
            if chars[index] in "\r\n":
                state = None
            else:
                chars[index] = " "
            index += 1
            continue
        if state == "block-comment":
            if (
                index + 1 < len(chars)
                and chars[index] == "*"
                and chars[index + 1] == "/"
            ):
                chars[index] = chars[index + 1] = " "
                state = None
                index += 2
            else:
                if chars[index] not in "\r\n":
                    chars[index] = " "
                index += 1
            continue
        if state == "string":
            if text.startswith(delimiter, index):
                for offset in range(index, index + len(delimiter)):
                    chars[offset] = " "
                index += len(delimiter)
                state = None
                continue
            if (
                delimiter in {"'", '"'}
                and suffix == ".sql"
                and text.startswith(delimiter * 2, index)
            ):
                chars[index] = chars[index + 1] = " "
                index += 2
                continue
            if chars[index] == "\\" and len(delimiter) == 1:
                chars[index] = " "
                if index + 1 < len(chars):
                    chars[index + 1] = " "
                index += 2
                continue
            if chars[index] not in "\r\n":
                chars[index] = " "
            index += 1
            continue

        if (
            suffix in _SLASH_COMMENT_SUFFIXES
            and index + 1 < len(chars)
            and text.startswith("//", index)
        ):
            chars[index] = chars[index + 1] = " "
            state = "line-comment"
            index += 2
            continue
        if (
            suffix in _SLASH_COMMENT_SUFFIXES | _DASH_COMMENT_SUFFIXES
            and index + 1 < len(chars)
            and text.startswith("/*", index)
        ):
            chars[index] = chars[index + 1] = " "
            state = "block-comment"
            index += 2
            continue
        if suffix in _HASH_COMMENT_SUFFIXES and chars[index] == "#":
            chars[index] = " "
            state = "line-comment"
            index += 1
            continue
        if (
            suffix in _DASH_COMMENT_SUFFIXES
            and index + 1 < len(chars)
            and text.startswith("--", index)
        ):
            chars[index] = chars[index + 1] = " "
            state = "line-comment"
            index += 2
            continue

        quote = chars[index]
        allowed_quotes = {"'", '"'}
        if suffix in _BACKTICK_STRING_SUFFIXES:
            allowed_quotes.add("`")
        if quote in allowed_quotes:
            delimiter = quote
            if (
                suffix == ".py"
                and index + 2 < len(chars)
                and text.startswith(quote * 3, index)
            ):
                delimiter = quote * 3
            for offset in range(index, index + len(delimiter)):
                chars[offset] = " "
            index += len(delimiter)
            state = "string"
            continue

        if suffix in _JS_REGEX_SUFFIXES and quote == "/":
            previous = index - 1
            while previous >= 0 and text[previous].isspace():
                previous -= 1
            previous_char = text[previous] if previous >= 0 else ""
            word_start = previous
            while (
                word_start >= 0
                and (
                    text[word_start].isalnum()
                    or text[word_start] == "_"
                )
            ):
                word_start -= 1
            previous_word = (
                text[word_start + 1 : previous + 1].casefold()
                if word_start < previous
                else ""
            )
            regex_allowed = (
                previous < 0
                or previous_char in "([{:;,=!?&|+-*%^~<>"
                or previous_word
                in {
                    "await",
                    "case",
                    "delete",
                    "in",
                    "instanceof",
                    "of",
                    "return",
                    "throw",
                    "typeof",
                    "void",
                    "yield",
                }
            )
            if regex_allowed:
                end = index + 1
                escaped = False
                in_class = False
                regex_end: int | None = None
                while end < len(chars) and chars[end] not in "\r\n":
                    char = chars[end]
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == "[":
                        in_class = True
                    elif char == "]":
                        in_class = False
                    elif char == "/" and not in_class:
                        regex_end = end + 1
                        while (
                            regex_end < len(chars)
                            and chars[regex_end].isalpha()
                        ):
                            regex_end += 1
                        break
                    end += 1
                if regex_end is not None:
                    for offset in range(index, regex_end):
                        chars[offset] = " "
                    index = regex_end
                    continue
        index += 1
    return "".join(chars)


def _anchor_offsets(text: str, anchor: str) -> list[int]:
    """Return exact identifier occurrences, or literal non-identifier hits."""

    if not anchor:
        return []
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", anchor):
        return [
            match.start()
            for match in re.finditer(
                r"(?<![A-Za-z0-9_])"
                + re.escape(anchor)
                + r"(?![A-Za-z0-9_])",
                text,
            )
        ]
    offsets: list[int] = []
    start = 0
    while True:
        offset = text.find(anchor, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + max(1, len(anchor))
    return offsets


def _anchor_offset(text: str, anchor: str) -> int:
    offsets = _anchor_offsets(text, anchor)
    return offsets[0] if offsets else -1


def _matching_delimiter(
    text: str,
    open_offset: int,
    opening: str,
    closing: str,
) -> int | None:
    depth = 0
    for offset in range(open_offset, len(text)):
        if text[offset] == opening:
            depth += 1
        elif text[offset] == closing:
            depth -= 1
            if depth == 0:
                return offset
    return None


def _definition_body_spans(
    code: str,
    symbol: str,
    suffix: str | None,
) -> list[tuple[int, int]]:
    """Return conservative body-only spans for real named definitions."""

    suffix = str(suffix or "").casefold()
    if suffix.endswith(_DECLARATION_SUFFIXES):
        return []
    escaped = re.escape(symbol)
    if suffix == ".py":
        pattern = re.compile(
            r"(?m)^(?P<indent>[ \t]*)(?:async\s+)?def\s+"
            + escaped
            + r"\s*\("
        )
        spans: list[tuple[int, int]] = []
        for match in pattern.finditer(code):
            header_end = code.find(":", match.end())
            if header_end < 0:
                continue
            body_start = code.find("\n", header_end)
            if body_start < 0:
                continue
            base_indent = len(match.group("indent").replace("\t", "    "))
            body_end = len(code)
            cursor = body_start + 1
            for line_match in re.finditer(r"(?m)^(.*)$", code[cursor:]):
                line = line_match.group(1)
                if not line.strip():
                    continue
                indent = len(
                    line[: len(line) - len(line.lstrip())].replace(
                        "\t",
                        "    ",
                    )
                )
                if indent <= base_indent:
                    body_end = cursor + line_match.start()
                    break
            spans.append((body_start + 1, body_end))
        return spans

    header_patterns: list[re.Pattern[str]] = [
        re.compile(
            r"(?m)^[ \t]*(?:export\s+)?(?:default\s+)?"
            r"(?:async\s+)?function\s+"
            + escaped
            + r"(?:\s*<[^>{};]+>)?\s*\("
        ),
    ]
    if suffix == ".go":
        header_patterns.append(re.compile(
            r"(?m)^[ \t]*func\s+(?:\([^)]*\)\s*)?"
            + escaped
            + r"\s*\("
        ))
    if suffix == ".rs":
        header_patterns.append(re.compile(
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+"
            + escaped
            + r"\s*(?:<[^>{};]+>)?\s*\("
        ))
    if suffix in {".js", ".jsx", ".ts", ".tsx", ".vue"}:
        header_patterns.append(re.compile(
            r"(?m)^[ \t]*(?!if\b|for\b|while\b|switch\b|catch\b|with\b|"
            r"return\b|throw\b|new\b)"
            r"(?:(?:public|private|protected|static|async|abstract|"
            r"override|readonly)\s+)*"
            + escaped
            + r"\s*\("
        ))
    if suffix in {
        ".c",
        ".cc",
        ".cpp",
        ".cs",
        ".h",
        ".hpp",
        ".java",
        ".kt",
        ".kts",
        ".php",
        ".scala",
        ".swift",
    }:
        header_patterns.append(re.compile(
            r"(?m)^[ \t]*(?!if\b|for\b|while\b|switch\b|catch\b|with\b|"
            r"return\b|throw\b|new\b)"
            r"(?:(?:public|private|protected|internal|static|final|virtual|"
            r"override|async|abstract|synchronized|native|inline|constexpr|"
            r"extern)\s+)*"
            r"[A-Za-z_][A-Za-z0-9_:<>,.?\[\]*& \t]*[ \t]+"
            + escaped
            + r"\s*\("
        ))
    spans: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for pattern in header_patterns:
        for match in pattern.finditer(code):
            open_paren = code.find("(", match.start(), match.end() + 1)
            if open_paren < 0:
                continue
            close_paren = _matching_delimiter(code, open_paren, "(", ")")
            if close_paren is None:
                continue
            cursor = close_paren + 1
            while cursor < len(code) and code[cursor].isspace():
                cursor += 1
            if (
                suffix in {".ts", ".tsx", ".js", ".jsx", ".vue"}
                and cursor < len(code)
                and code[cursor] == ":"
            ):
                annotation_start = cursor + 1
                while (
                    annotation_start < len(code)
                    and code[annotation_start].isspace()
                ):
                    annotation_start += 1
                if (
                    annotation_start < len(code)
                    and code[annotation_start] == "{"
                ):
                    continue
            body_open = code.find("{", cursor, min(len(code), cursor + 1000))
            semicolon = code.find(";", cursor, min(len(code), cursor + 1000))
            if body_open < 0 or (semicolon >= 0 and semicolon < body_open):
                continue
            body_close = _matching_delimiter(code, body_open, "{", "}")
            if body_close is None:
                continue
            span = (body_open + 1, body_close)
            if span not in seen:
                seen.add(span)
                spans.append(span)

    arrow_pattern = re.compile(
        r"(?m)^[ \t]*(?:export\s+)?(?:const|let|var)\s+"
        + escaped
        + r"(?:\s*:[^=\n]+)?\s*=\s*(?:async\s+)?"
        r"(?:\([^;\n]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>\s*\{"
    )
    for match in arrow_pattern.finditer(code):
        body_open = code.rfind("{", match.start(), match.end())
        if body_open < 0:
            continue
        body_close = _matching_delimiter(code, body_open, "{", "}")
        if body_close is None:
            continue
        span = (body_open + 1, body_close)
        if span not in seen:
            seen.add(span)
            spans.append(span)
    return sorted(spans)


def _scope_has_anchor(
    code: str,
    span: tuple[int, int],
    anchor: str,
) -> bool:
    return _anchor_offset(code[span[0] : span[1]], anchor) >= 0


def _scope_calls_symbol(
    code: str,
    span: tuple[int, int],
    symbol: str,
) -> bool:
    body = code[span[0] : span[1]]
    return bool(
        re.search(
            r"(?<![A-Za-z0-9_])"
            + re.escape(symbol)
            + r"(?![A-Za-z0-9_])\s*\(",
            body,
        )
    )


def _called_symbols(
    text: str,
    suffix: str | None = None,
    *,
    already_masked: bool = False,
) -> set[str]:
    code = text if already_masked else _mask_non_code(text, suffix)
    symbols = set(
        re.findall(r"(?:\.|->)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(", code)
    )
    symbols.update(
        re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", code)
    )
    return {
        symbol
        for symbol in symbols
        if symbol.casefold() not in WEAK_LINKAGE_SEEDS
        and symbol.casefold() not in COMMON_LEXICAL_TOKENS
        and symbol.casefold()
        not in {
            "case",
            "catch",
            "elif",
            "for",
            "foreach",
            "if",
            "match",
            "new",
            "switch",
            "while",
        }
    }


def _defined_symbols(
    text: str,
    suffix: str | None = None,
    *,
    already_masked: bool = False,
) -> set[str]:
    code = text if already_masked else _mask_non_code(text, suffix)
    patterns = (
        r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\bdef\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        r"\b(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*="
        r"\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>",
    )
    symbols: set[str] = set()
    for pattern in patterns:
        symbols.update(re.findall(pattern, code))
    return symbols


def _scope_definition_symbols(
    text: str,
    suffix: str | None = None,
    *,
    already_masked: bool = False,
) -> set[str]:
    """Definitions that own executable scopes, including JS/TS methods."""

    code = text if already_masked else _mask_non_code(text, suffix)
    normalized_suffix = str(suffix or "").casefold()
    symbols = _defined_symbols(
        code,
        normalized_suffix,
        already_masked=True,
    )
    if normalized_suffix in {".js", ".jsx", ".ts", ".tsx", ".vue"}:
        method_pattern = re.compile(
            r"(?m)^[ \t]*(?!if\b|for\b|while\b|switch\b|catch\b|with\b|"
            r"return\b|throw\b|new\b)"
            r"(?:(?:public|private|protected|static|async|abstract|override|"
            r"readonly|get|set)\s+)*"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
        )
        for match in method_pattern.finditer(code):
            symbol = match.group(1)
            if _definition_body_spans(
                code,
                symbol,
                normalized_suffix,
            ):
                symbols.add(symbol)
    return symbols


def _is_distinctive_relation_symbol(symbol: str) -> bool:
    return (
        len(symbol) >= 10
        or "_" in symbol
        or any(character.isupper() for character in symbol[1:])
    )


def _context_relation_symbols(
    context_pack: dict[str, Any] | None,
    evidence: list[dict[str, Any]],
) -> tuple[set[str], set[str]]:
    # Consumer-callee bundles contain both a callsite and a definition body.
    # Only their explicitly attributed callee edge may seed traversal; nested
    # body calls must not become unrelated Stage 2 roots.
    called: set[str] = set()
    defined: set[str] = set()
    for item in evidence:
        if item.get("section") == "consumer_callees":
            continue
        suffix = Path(str(item.get("path") or "")).suffix.casefold()
        excerpt = str(item.get("excerpt") or "")
        called.update(_called_symbols(excerpt, suffix))
        defined.update(_scope_definition_symbols(excerpt, suffix))
    for item in evidence:
        if (
            item.get("section") == "consumer_callees"
            and _consumer_callee_evidence_supports(
                item,
                "consumer-sink",
                str(item.get("callee") or ""),
            )
        ):
            callee = str(item["callee"])
            called.add(callee)
            defined.add(callee)
    defined.update(
        _normalize_list((context_pack or {}).get("changed_enclosing_names"))
    )
    return called, defined


_GUARD_NAME_RE = re.compile(
    r"(?:auth|authori[sz]e|permission|policy|guard|check|verify|validate|"
    r"allow|deny|scope|role|csrf|token|credential|signature)",
    re.IGNORECASE,
)
_EVENT_NAME_RE = re.compile(
    r"(?:event|command|message|notification|changed|created|updated|deleted)$",
    re.IGNORECASE,
)


def _fallback_structural_seeds(
    context_pack: dict[str, Any] | None,
) -> dict[str, list[str]]:
    """Derive conservative seeds when an older Stage 0B pack lacks them.

    This fallback deliberately uses touched excerpts only. Related/importer
    excerpts must not become dynamic roots for the current PR.
    """

    context_pack = context_pack or {}
    touched_items = [
        item
        for item in context_pack.get("touched_hunk_excerpts", []) or []
        if isinstance(item, dict)
    ]
    touched_text = "\n".join(
        str(item.get("excerpt") or "")
        for item in touched_items
    )
    definitions: set[str] = set()
    calls: set[str] = set()
    for item in touched_items:
        excerpt = str(item.get("excerpt") or "")
        suffix = Path(str(item.get("path") or "")).suffix.casefold()
        definitions.update(_scope_definition_symbols(excerpt, suffix))
        calls.update(_called_symbols(excerpt, suffix))
    definitions.update(
        _normalize_list(context_pack.get("changed_enclosing_names"))
    )
    calls -= definitions
    changed_symbols = _normalize_list(context_pack.get("changed_symbols"))
    changed_routes = _normalize_list(
        re.findall(r"""["'](/[^"'{}\s]{2,})["']""", touched_text)
    )
    event_names = sorted(
        {
            symbol
            for symbol in [*changed_symbols, *calls, *definitions]
            if _EVENT_NAME_RE.search(symbol)
        },
        key=lambda item: (item.casefold(), item),
    )
    guard_calls = sorted(
        {
            symbol
            for symbol in calls
            if _GUARD_NAME_RE.search(symbol)
        },
        key=lambda item: (item.casefold(), item),
    )
    return {
        "changed-call-targets": sorted(
            calls,
            key=lambda item: (item.casefold(), item),
        ),
        "changed-definitions": sorted(
            definitions,
            key=lambda item: (item.casefold(), item),
        ),
        "changed-symbols": changed_symbols,
        "removed-call-targets": [],
        "changed-routes": changed_routes,
        "request-fields": _normalize_list(context_pack.get("context_keys")),
        "event-names": event_names,
        "guard-calls": guard_calls,
    }


def _structural_seed_candidates(
    source: str,
    context_pack: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    provided = (
        (context_pack or {}).get("structural_seeds")
        if isinstance((context_pack or {}).get("structural_seeds"), dict)
        else {}
    )
    fallback = _fallback_structural_seeds(context_pack)
    raw_values = provided.get(source)
    if raw_values is None:
        raw_values = fallback.get(source, [])
    if not isinstance(raw_values, (list, tuple, set)):
        raw_values = [raw_values]

    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw_value in enumerate(raw_values):
        if isinstance(raw_value, dict):
            value = str(
                raw_value.get("value")
                or raw_value.get("symbol")
                or raw_value.get("name")
                or ""
            ).strip()
            try:
                score = float(raw_value.get("score", 1.0))
            except (TypeError, ValueError):
                score = 1.0
            reasons = _normalize_list(raw_value.get("reasons"))
        else:
            value = str(raw_value or "").strip()
            score = max(0.5, 1.0 - index * 0.01)
            reasons = []
        key = value.casefold()
        if (
            not value
            or key in seen
            or key in COMMON_LEXICAL_TOKENS
            or key in WEAK_LINKAGE_SEEDS
        ):
            continue
        seen.add(key)
        candidates.append(
            {
                "value": value,
                "score": max(0.0, min(1.0, score)),
                "origin": "dynamic",
                "source": source,
                "reasons": reasons or [f"structural_seed:{source}"],
            }
        )
    return candidates


def _resolve_request_anchors(
    request: dict[str, Any],
    context_pack: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Resolve literal/dynamic/hybrid anchor candidates for one PR."""

    literal_anchors = _normalize_list(
        request.get("literal_anchors") or request.get("anchors")
    )
    anchor_sources = _normalize_enum_list(request.get("anchor_sources"))
    anchor_hints = {
        hint.casefold()
        for hint in _normalize_list(request.get("anchor_hints"))
    }
    constraints = set(
        _normalize_enum_list(request.get("anchor_constraints"))
    )
    mode = str(
        request.get("anchor_mode")
        or _anchor_mode(literal_anchors, anchor_sources)
    )
    try:
        max_anchors_value = request.get("max_anchors")
        max_anchors = int(
            5
            if max_anchors_value is None or max_anchors_value == ""
            else max_anchors_value
        )
    except (TypeError, ValueError):
        max_anchors = 5
    max_anchors = max(1, min(20, max_anchors))

    candidates: dict[str, dict[str, Any]] = {}
    for source in anchor_sources:
        for candidate in _structural_seed_candidates(source, context_pack):
            value = candidate["value"]
            if (
                "distinctive-symbol-only" in constraints
                and source != "changed-routes"
                and not _is_distinctive_relation_symbol(value)
            ):
                continue
            if value.casefold() in anchor_hints:
                candidate["score"] = min(1.0, candidate["score"] + 0.10)
                candidate["reasons"] = [
                    *candidate["reasons"],
                    "matched_anchor_hint",
                ]
            key = value.casefold()
            previous = candidates.get(key)
            if previous is None or candidate["score"] > previous["score"]:
                candidates[key] = candidate
            elif previous is not None:
                previous["reasons"] = _normalize_list(
                    [*previous["reasons"], *candidate["reasons"]]
                )

    for value in literal_anchors:
        key = value.casefold()
        if mode == "literal":
            score = 1.0
            origin = "literal"
        else:
            # A hybrid literal is a fallback/hint, not a hard requirement.
            score = 0.85
            origin = "hybrid-literal-fallback"
        candidate = {
            "value": value,
            "score": score,
            "origin": origin,
            "source": None,
            "reasons": [origin],
        }
        previous = candidates.get(key)
        if previous is None:
            candidates[key] = candidate
        else:
            previous["reasons"] = _normalize_list(
                [*previous["reasons"], "matched_literal_fallback"]
            )
            previous["score"] = max(previous["score"], score)

    ordered = sorted(
        candidates.values(),
        key=lambda item: (
            -float(item["score"]),
            str(item["value"]).casefold(),
            str(item["value"]),
        ),
    )
    hinted_candidates = [
        item
        for item in ordered
        if str(item["value"]).casefold() in anchor_hints
    ]
    if mode == "hybrid" and literal_anchors:
        literal_keys = {value.casefold() for value in literal_anchors}
        literal_candidates = [
            item
            for item in ordered
            if str(item["value"]).casefold() in literal_keys
        ]
        dynamic_candidates = [
            item
            for item in ordered
            if str(item["value"]).casefold() not in literal_keys
        ]
        hinted_dynamic = [
            item
            for item in dynamic_candidates
            if str(item["value"]).casefold() in anchor_hints
        ]
        ordinary_dynamic = [
            item
            for item in dynamic_candidates
            if str(item["value"]).casefold() not in anchor_hints
        ]
        # Reserve space for every literal baseline candidate and explicit
        # dynamic hint up to the budget. The fixed baseline is attempted
        # first, while dynamic roots remain available as the generalizing
        # branch of the same auditable request.
        literal_candidates = literal_candidates[:max_anchors]
        remaining = max(0, max_anchors - len(literal_candidates))
        hinted_dynamic = hinted_dynamic[:remaining]
        remaining -= len(hinted_dynamic)
        return [
            *literal_candidates,
            *hinted_dynamic,
            *ordinary_dynamic[:remaining],
        ]
    if hinted_candidates:
        ordinary_candidates = [
            item
            for item in ordered
            if str(item["value"]).casefold() not in anchor_hints
        ]
        hinted_candidates = hinted_candidates[:max_anchors]
        return [
            *hinted_candidates,
            *ordinary_candidates[: max_anchors - len(hinted_candidates)],
        ]
    return ordered[:max_anchors]


def _is_non_production_path(relative_path: str) -> bool:
    file_name = Path(relative_path).name.casefold()
    if (
        ".spec." in file_name
        or ".test." in file_name
        or file_name.endswith("_test.go")
        or file_name.startswith("test_")
    ):
        return True
    parts = {part.casefold() for part in Path(relative_path).parts}
    return bool(
        parts
        & {
            "__fixtures__",
            "__mocks__",
            "__snapshots__",
            "fixture",
            "fixtures",
            "generated",
            "mocks",
            "test",
            "tests",
            "vendor",
        }
    )


def _is_noise_path(relative_path: str, touched_files: set[str]) -> bool:
    normalized = relative_path.replace("\\", "/")
    touched_keys = {path.replace("\\", "/") for path in touched_files}
    if normalized in touched_keys:
        return False
    return _is_non_production_path(relative_path)


def _linkage_reasons(
    directive_type: str,
    anchor: str,
    relative_path: str,
    text: str,
    context_paths: set[str],
    touched_files: set[str],
    context_called_symbols: set[str],
    context_defined_symbols: set[str],
    suffix: str | None = None,
    *,
    already_masked: bool = False,
) -> tuple[list[str], int | None]:
    """Explain why an anchor occurrence is structurally tied to the PR.

    Merely existing somewhere in the checkout is not enough.  That old rule
    made a candidate self-confirm whenever its source-repo anchor happened to
    be present in an unrelated area of the same repository.
    """

    code = text if already_masked else _mask_non_code(text, suffix)
    reasons: list[str] = []
    evidence_offsets: list[int] = []
    stage0b_selected = relative_path in context_paths

    parent = Path(relative_path).parent
    if directive_type == "sibling-endpoint":
        if stage0b_selected:
            reasons.append("already_selected_by_stage0b_v1")
        elif any(Path(path).parent == parent for path in touched_files):
            reasons.append("same_directory_as_touched_file")
        elif any(Path(path).parent == parent for path in context_paths):
            reasons.append("same_directory_as_stage0b_peer")
        first_anchor = _anchor_offset(code, anchor)
        if reasons and first_anchor >= 0:
            evidence_offsets.append(first_anchor)

    candidate_definitions = _scope_definition_symbols(
        code,
        suffix,
        already_masked=True,
    )
    candidate_calls = _called_symbols(
        code,
        suffix,
        already_masked=True,
    )
    scope_records: list[dict[str, Any]] = []
    for scope_symbol in sorted(candidate_definitions):
        for span in _definition_body_spans(
            code,
            scope_symbol,
            suffix,
        ):
            scope_records.append(
                {
                    "symbol": scope_symbol,
                    "span": span,
                }
            )

    def direct_scope_body(
        record: dict[str, Any],
    ) -> tuple[str, int]:
        start, end = record["span"]
        body_chars = list(code[start:end])
        for nested in scope_records:
            nested_start, nested_end = nested["span"]
            if (
                nested is record
                or nested_start < start
                or nested_end > end
                or (nested_start == start and nested_end == end)
            ):
                continue
            header_floor = max(start, nested_start - 1000)
            header_slice = code[header_floor:nested_start]
            header_offsets = _anchor_offsets(
                header_slice,
                str(nested["symbol"]),
            )
            mask_start = (
                header_floor + header_offsets[-1]
                if header_offsets
                else code.rfind("\n", start, nested_start) + 1
            )
            for offset in range(
                max(start, mask_start) - start,
                min(end, nested_end) - start,
            ):
                if body_chars[offset] not in "\r\n":
                    body_chars[offset] = " "
        return "".join(body_chars), start

    def scope_anchor_offset(record: dict[str, Any]) -> int:
        body, body_start = direct_scope_body(record)
        if anchor == record["symbol"]:
            header_floor = max(0, body_start - 1200)
            header_offsets = _anchor_offsets(
                code[header_floor:body_start],
                anchor,
            )
            return (
                header_floor + header_offsets[-1]
                if header_offsets
                else -1
            )
        local_offset = _anchor_offset(body, anchor)
        return (
            body_start + local_offset
            if local_offset >= 0
            else -1
        )

    def scope_calls(record: dict[str, Any], symbol: str) -> bool:
        body, _ = direct_scope_body(record)
        return _scope_calls_symbol(
            body,
            (0, len(body)),
            symbol,
        )

    if directive_type == "consumer-sink":
        implementation_edges: list[str] = []
        for record in scope_records:
            symbol = str(record["symbol"])
            if symbol not in context_called_symbols:
                continue
            relation_offset = scope_anchor_offset(record)
            if relation_offset >= 0:
                implementation_edges.append(symbol)
                evidence_offsets.append(relation_offset)
        if implementation_edges:
            reasons.append(
                "implements_method_called_from_stage0b_v1:"
                + ",".join(sorted(set(implementation_edges))[:4])
            )
    elif directive_type == "caller-source":
        caller_edges: set[str] = set()
        for record in scope_records:
            relation_offset = scope_anchor_offset(record)
            if relation_offset < 0:
                continue
            matched = {
                symbol
                for symbol in context_defined_symbols
                if _is_distinctive_relation_symbol(symbol)
                and scope_calls(record, symbol)
            }
            if matched:
                caller_edges.update(matched)
                evidence_offsets.append(relation_offset)
        if caller_edges:
            reasons.append(
                "calls_symbol_defined_in_stage0b_v1:"
                + ",".join(sorted(caller_edges)[:4])
            )
    elif directive_type == "guard-def":
        direct_guard_offsets = [
            scope_anchor_offset(record)
            for record in scope_records
            if record["symbol"] == anchor
        ]
        direct_guard_offsets = [
            offset for offset in direct_guard_offsets if offset >= 0
        ]
        if anchor in context_called_symbols and direct_guard_offsets:
            reasons.append(
                "defines_guard_called_from_stage0b_v1:" + anchor
            )
            evidence_offsets.extend(direct_guard_offsets)
        shared_guard_sources: set[str] = set()
        for record in scope_records:
            relation_offset = scope_anchor_offset(record)
            if relation_offset < 0:
                continue
            matched = {
                symbol
                for symbol in context_called_symbols & candidate_calls
                if symbol != anchor
                if _is_distinctive_relation_symbol(symbol)
                and scope_calls(record, symbol)
            }
            if matched:
                shared_guard_sources.update(matched)
                evidence_offsets.append(relation_offset)
        if shared_guard_sources:
            reasons.append(
                "shares_guard_source_called_from_stage0b_v1:"
                + ",".join(sorted(shared_guard_sources)[:4])
            )
    # A guard definition must be reached through a shared source/lookup call
    # or already be present in the automatic context.  A distant definition or
    # a same-directory file alone is insufficient.
    return reasons, (evidence_offsets[0] if evidence_offsets else None)


def execute_loopback(
    profile: dict[str, Any],
    context_pack: dict[str, Any] | None,
    repo_root: Path | None,
    config: Stage2Config,
) -> dict[str, Any]:
    start = time.time()
    request_specs = profile.get("retrieval_requests", []) or []
    result: dict[str, Any] = {
        "profile_id": profile["profile_id"],
        "contract_status": profile.get("retrieval_contract_status"),
        "request_specs": request_specs,
        "requests": [],
        "anchor_resolution": [],
        "request_results": [],
        "hits": [],
        "unresolved": [],
        "truncated": [],
        "candidates_dropped": [],
    }
    if profile.get("retrieval_mode") != "two_stage":
        result["status"] = "not_required"
        result["elapsed_seconds"] = 0.0
        return result
    if profile.get("retrieval_contract_status") != "validated":
        result["status"] = "contract_incomplete"
        result["unresolved"].extend(profile.get("retrieval_contract_errors", []))
        result["elapsed_seconds"] = 0.0
        return result

    requests: list[dict[str, Any]] = []
    for request_index, request_spec in enumerate(request_specs):
        candidates = _resolve_request_anchors(request_spec, context_pack)
        runtime_request = {
            **request_spec,
            "anchors": [candidate["value"] for candidate in candidates],
            "anchor_candidates": candidates,
        }
        requests.append(runtime_request)
        result["anchor_resolution"].append(
            {
                "request_index": request_index,
                "entry_id": request_spec.get("entry_id"),
                "mode": request_spec.get("anchor_mode"),
                "sources": request_spec.get("anchor_sources", []),
                "constraints": request_spec.get("anchor_constraints", []),
                "candidates": candidates,
                "status": "resolved" if candidates else "empty",
            }
        )
    result["requests"] = requests

    evidence = _context_evidence(context_pack)
    touched_files = set(_normalize_list((context_pack or {}).get("touched_files")))
    touched_file_keys = {
        path.replace("\\", "/")
        for path in touched_files
    }
    context_paths = {
        item["path"]
        for item in evidence
        if item.get("path")
        and item.get("section") != "consumer_callees"
    }
    context_called_symbols, context_defined_symbols = _context_relation_symbols(
        context_pack,
        evidence,
    )
    consumer_callee_attribution: dict[str, set[str]] = {}
    consumer_callee_paths_by_anchor: dict[str, set[str]] = {}
    for item in evidence:
        if (
            item.get("section") == "consumer_callees"
            and item.get("path")
            and item.get("callee")
        ):
            key = str(item["path"]).replace("\\", "/")
            callee = str(item["callee"])
            consumer_callee_attribution.setdefault(key, set()).add(callee)
            consumer_callee_paths_by_anchor.setdefault(
                callee,
                set(),
            ).add(key)
    available_repo = repo_root is not None and repo_root.is_dir()
    if available_repo:
        assert repo_root is not None
        repo_root = repo_root.resolve()
        for relative_path in sorted(touched_files):
            path = (repo_root / relative_path).resolve()
            try:
                path.relative_to(repo_root)
            except ValueError:
                continue
            if (
                not path.is_file()
                or path.suffix.casefold() not in SCANNABLE_SUFFIXES
            ):
                continue
            try:
                if path.stat().st_size > config.max_loopback_file_bytes:
                    continue
                full_text = path.read_text(
                    encoding="utf-8",
                    errors="replace",
                )
            except OSError:
                continue
            context_paths.add(relative_path)
            context_called_symbols.update(
                _called_symbols(full_text, path.suffix.casefold())
            )
            context_defined_symbols.update(
                _scope_definition_symbols(
                    full_text,
                    path.suffix.casefold(),
                )
            )
    request_hits: dict[int, list[dict[str, Any]]] = {
        index: [] for index in range(len(requests))
    }
    anchor_requests: dict[str, set[int]] = {}
    anchor_meta: dict[tuple[int, str], dict[str, Any]] = {}
    for request_index, request in enumerate(requests):
        candidates_by_value = {
            str(candidate.get("value")): candidate
            for candidate in request.get("anchor_candidates", []) or []
            if isinstance(candidate, dict) and candidate.get("value")
        }
        for anchor in request["anchors"]:
            candidate = candidates_by_value.get(anchor, {})
            anchor_meta[(request_index, anchor)] = candidate
            anchor_requests.setdefault(anchor, set()).add(request_index)
            for item in evidence:
                # Generic Stage 0B excerpts are traversal roots, not proof that
                # a directive's target relation has already been reached.
                # ``consumer_callees`` is the sole direct-hit section because
                # fix4 records its source, binding, callsite and unique
                # definition as an explicit attributed edge.
                if item.get("section") != "consumer_callees":
                    continue
                constraints = set(
                    _normalize_enum_list(request.get("anchor_constraints"))
                )
                if (
                    "production-code-only" in constraints
                    and item.get("path")
                    and _is_non_production_path(str(item["path"]))
                ):
                    continue
                if (
                    "outside-touched-files" in constraints
                    and str(item.get("path") or "").replace("\\", "/")
                    in touched_file_keys
                ):
                    continue
                if (
                    candidate.get("origin") == "dynamic"
                    and request["type"]
                    in {"consumer-sink", "caller-source", "guard-def"}
                    and item.get("section") != "consumer_callees"
                ):
                    # Dynamic roots identify the traversal start in the
                    # touched code. Their callsite/definition is not the file
                    # retrieval result we are trying to prove.
                    continue
                if not _consumer_callee_evidence_supports(
                    item,
                    str(request["type"]),
                    anchor,
                ):
                    continue
                offset = _anchor_offset(
                    _mask_non_code(
                        str(item["excerpt"]),
                        Path(str(item.get("path") or "")).suffix,
                    ),
                    anchor,
                )
                if offset < 0:
                    continue
                is_consumer_callee_edge = (
                    item.get("section") == "consumer_callees"
                )
                linkage_reasons = [
                    f"context_section:{item['section']}"
                ]
                if is_consumer_callee_edge:
                    linkage_reasons.extend(
                        [
                            "consumer_source:"
                            + str(item.get("source_symbol")),
                            "consumer_bound_variables:"
                            + ",".join(
                                _normalize_list(
                                    item.get("bound_variables")
                                )
                            ),
                            "consumer_callsite:"
                            + str(item.get("from"))
                            + ":"
                            + str(item.get("callsite_line")),
                        ]
                    )
                    callsite_excerpt = str(
                        item.get("callsite_excerpt") or ""
                    ).strip()
                    definition_excerpt = str(
                        item.get("definition_excerpt") or ""
                    ).strip()
                    evidence_excerpt = (
                        "[consumer callsite: "
                        + str(item.get("from"))
                        + "]\n"
                        + callsite_excerpt
                        + "\n[callee definition: "
                        + str(item.get("path"))
                        + "]\n"
                        + definition_excerpt
                    ).strip()
                else:
                    evidence_excerpt = _excerpt(
                        item["excerpt"],
                        offset,
                    )
                hit = {
                    "request_index": request_index,
                    "entry_id": request.get("entry_id"),
                    "stage": request.get("stage"),
                    "path": item.get("path"),
                    "anchor": anchor,
                    "anchor_origin": candidate.get("origin"),
                    "anchor_source": candidate.get("source"),
                    "directive_types": [request["type"]],
                    "relation": (
                        item.get("relation")
                        if is_consumer_callee_edge
                        else "stage0b_v1_anchor_reference"
                    ),
                    "linkage_reasons": linkage_reasons,
                    "excerpt": evidence_excerpt,
                }
                request_hits[request_index].append(hit)
                result["hits"].append(hit)
                break

    scanned_files = 0
    hit_cap = False
    if available_repo:
        assert repo_root is not None
        for path in _iter_repo_files(repo_root, config.max_loopback_files):
            scanned_files += 1
            try:
                stat = path.stat()
            except OSError:
                continue
            relative_path = str(path.relative_to(repo_root))
            if _is_noise_path(relative_path, touched_files):
                continue
            if stat.st_size > config.max_loopback_file_bytes:
                result["truncated"].append(
                    {
                        "path": relative_path,
                        "reason": "file_too_large",
                    }
                )
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            suffix = path.suffix.casefold()
            code_text = _mask_non_code(text, suffix)
            for anchor, request_indexes in anchor_requests.items():
                offset = _anchor_offset(code_text, anchor)
                if offset < 0:
                    continue
                for request_index in sorted(request_indexes):
                    request = requests[request_index]
                    existing_hits = request_hits[request_index]
                    if existing_hits and request.get("anchor_mode") != "hybrid":
                        continue
                    if any(
                        hit.get("anchor") == anchor
                        for hit in existing_hits
                    ):
                        continue
                    constraints = set(
                        _normalize_enum_list(
                            request.get("anchor_constraints")
                        )
                    )
                    if (
                        "production-code-only" in constraints
                        and _is_non_production_path(relative_path)
                    ):
                        continue
                    if (
                        "outside-touched-files" in constraints
                        and relative_path.replace("\\", "/")
                        in touched_file_keys
                    ):
                        continue
                    if (
                        request["type"]
                        in {"caller-source", "consumer-sink", "guard-def"}
                        and relative_path.casefold().endswith(
                            _DECLARATION_SUFFIXES
                        )
                    ):
                        continue
                    candidate = anchor_meta.get((request_index, anchor), {})
                    attributed_paths = consumer_callee_paths_by_anchor.get(
                        anchor,
                        set(),
                    )
                    if (
                        attributed_paths
                        and relative_path.replace("\\", "/")
                        not in attributed_paths
                    ):
                        if len(result["candidates_dropped"]) < 40:
                            result["candidates_dropped"].append(
                                {
                                    "request_index": request_index,
                                    "entry_id": request.get("entry_id"),
                                    "path": relative_path,
                                    "anchor": anchor,
                                    "anchor_origin": candidate.get("origin"),
                                    "anchor_source": candidate.get("source"),
                                    "reason": (
                                        "consumer-callee anchor is attributed "
                                        "to different path(s): "
                                        + ",".join(
                                            sorted(attributed_paths)
                                        )
                                    ),
                                }
                            )
                        continue
                    attributed_callees = consumer_callee_attribution.get(
                        relative_path.replace("\\", "/"),
                        set(),
                    )
                    if (
                        attributed_callees
                        and anchor not in attributed_callees
                    ):
                        if len(result["candidates_dropped"]) < 40:
                            result["candidates_dropped"].append(
                                {
                                    "request_index": request_index,
                                    "entry_id": request.get("entry_id"),
                                    "path": relative_path,
                                    "anchor": anchor,
                                    "anchor_origin": candidate.get("origin"),
                                    "anchor_source": candidate.get("source"),
                                    "reason": (
                                        "consumer-callee file is attributed "
                                        "only to: "
                                        + ",".join(
                                            sorted(attributed_callees)
                                        )
                                    ),
                                }
                            )
                        continue
                    if (
                        candidate.get("origin") == "dynamic"
                        and request["type"]
                        in {"consumer-sink", "caller-source", "guard-def"}
                        and relative_path.replace("\\", "/")
                        in touched_file_keys
                    ):
                        continue
                    linkage_reasons, evidence_offset = _linkage_reasons(
                        request["type"],
                        anchor,
                        relative_path,
                        text,
                        context_paths,
                        touched_files,
                        context_called_symbols,
                        context_defined_symbols,
                        suffix,
                        already_masked=True,
                    )
                    if not linkage_reasons:
                        if len(result["candidates_dropped"]) < 40:
                            result["candidates_dropped"].append(
                                {
                                    "request_index": request_index,
                                    "entry_id": request.get("entry_id"),
                                    "path": relative_path,
                                    "anchor": anchor,
                                    "anchor_origin": candidate.get("origin"),
                                    "anchor_source": candidate.get("source"),
                                    "reason": "anchor occurrence has no deterministic edge to Stage 0B v1",
                                }
                        )
                        continue
                    if evidence_offset is None:
                        if len(result["candidates_dropped"]) < 40:
                            result["candidates_dropped"].append(
                                {
                                    "request_index": request_index,
                                    "entry_id": request.get("entry_id"),
                                    "path": relative_path,
                                    "anchor": anchor,
                                    "anchor_origin": candidate.get("origin"),
                                    "anchor_source": candidate.get("source"),
                                    "reason": (
                                        "grounded linkage has no attributable "
                                        "anchor location"
                                    ),
                                }
                            )
                        continue
                    hit = {
                        "request_index": request_index,
                        "entry_id": request.get("entry_id"),
                        "stage": request.get("stage"),
                        "path": relative_path,
                        "anchor": anchor,
                        "anchor_origin": candidate.get("origin"),
                        "anchor_source": candidate.get("source"),
                        "directive_types": [request["type"]],
                        "relation": "directed_anchor_reference",
                        "linkage_reasons": linkage_reasons,
                        "excerpt": _excerpt(text, evidence_offset),
                    }
                    request_hits[request_index].append(hit)
                    result["hits"].append(hit)
                    if len(result["hits"]) >= config.max_loopback_hits:
                        hit_cap = True
                        break
                if hit_cap:
                    break
            if hit_cap:
                break

    if scanned_files >= config.max_loopback_files:
        result["truncated"].append(
            {
                "reason": "file_scan_cap",
                "cap": config.max_loopback_files,
            }
        )
    if hit_cap:
        result["truncated"].append(
            {
                "reason": "hit_cap",
                "cap": config.max_loopback_hits,
            }
        )

    # ``sibling-endpoint`` has a distinct deterministic expansion: once an
    # anchor-containing file is located, inspect nearby same-language files.
    # This is deliberately bounded and does not ask an LLM to guess siblings.
    sibling_source_hits = [
        hit
        for hit in result["hits"]
        if hit.get("path")
        and hit.get("request_index") is not None
        and "sibling-endpoint" in (hit.get("directive_types") or [])
    ]
    for source_hit in sibling_source_hits:
        source_hit["seed_only"] = True
        request_index = int(source_hit["request_index"])
        request_hits[request_index] = [
            hit
            for hit in request_hits[request_index]
            if hit is not source_hit
        ]
    sibling_hits = 0
    sibling_sources = sorted(
        {
            (
                str(hit["path"]),
                int(hit["request_index"]),
                str(hit.get("anchor") or ""),
                str(hit.get("anchor_origin") or ""),
                str(hit.get("anchor_source") or ""),
            )
            for hit in sibling_source_hits
        }
    )
    for (
        relative_source,
        request_index,
        source_anchor,
        source_anchor_origin,
        source_anchor_source,
    ) in (
        sibling_sources if available_repo else []
    ):
        assert repo_root is not None
        request = requests[request_index]
        constraints = set(
            _normalize_enum_list(request.get("anchor_constraints"))
        )
        source_path = (repo_root / relative_source).resolve()
        try:
            source_path.relative_to(repo_root)
        except ValueError:
            continue
        parent = source_path.parent
        try:
            siblings = sorted(parent.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for sibling in siblings:
            if (
                sibling == source_path
                or not sibling.is_file()
                or sibling.is_symlink()
                or sibling.suffix.casefold() != source_path.suffix.casefold()
            ):
                continue
            sibling_relative = str(sibling.relative_to(repo_root))
            if _is_noise_path(sibling_relative, touched_files):
                continue
            if (
                "production-code-only" in constraints
                and _is_non_production_path(sibling_relative)
            ):
                continue
            try:
                if sibling.stat().st_size > config.max_loopback_file_bytes:
                    continue
                sibling_text = sibling.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            sibling_hit = {
                "request_index": request_index,
                "entry_id": request.get("entry_id"),
                "stage": request.get("stage"),
                "path": sibling_relative,
                "anchor": source_anchor or Path(relative_source).name,
                "anchor_origin": source_anchor_origin or None,
                "anchor_source": source_anchor_source or None,
                "directive_types": ["sibling-endpoint"],
                "relation": "same_directory_same_language_sibling",
                "linkage_reasons": [
                    "sibling_of_grounded_anchor_file:"
                    + relative_source
                ],
                "excerpt": sibling_text[:1100],
            }
            request_hits[request_index].append(sibling_hit)
            result["hits"].append(sibling_hit)
            sibling_hits += 1
            if sibling_hits >= 6 or len(result["hits"]) >= config.max_loopback_hits:
                break
        if sibling_hits >= 6 or len(result["hits"]) >= config.max_loopback_hits:
            break

    resolved_requests = 0
    for request_index, request in enumerate(requests):
        hits = request_hits[request_index]
        status = "resolved" if hits else "unresolved"
        if hits:
            resolved_requests += 1
        else:
            anchors_text = ", ".join(request.get("anchors", []))
            if not request.get("anchors"):
                result["unresolved"].append(
                    f"{request.get('entry_id') or request_index}: "
                    "anchor selector produced no candidate for source(s): "
                    + ", ".join(request.get("anchor_sources", []) or [])
                )
            else:
                result["unresolved"].append(
                    f"{request.get('entry_id') or request_index}: no grounded "
                    f"{request.get('type')} edge for anchor candidate(s): "
                    f"{anchors_text}"
                )
        result["request_results"].append(
            {
                "request_index": request_index,
                "entry_id": request.get("entry_id"),
                "stage": request.get("stage"),
                "type": request.get("type"),
                "anchors": request.get("anchors"),
                "anchor_mode": request.get("anchor_mode"),
                "anchor_sources": request.get("anchor_sources", []),
                "anchor_candidates": request.get("anchor_candidates", []),
                "status": status,
                "hit_count": len(hits),
                "literal_hit_count": sum(
                    str(hit.get("anchor_origin") or "").startswith(
                        ("literal", "hybrid-literal")
                    )
                    for hit in hits
                ),
                "dynamic_hit_count": sum(
                    hit.get("anchor_origin") == "dynamic"
                    for hit in hits
                ),
            }
        )

    if resolved_requests == len(requests):
        result["status"] = "resolved"
    elif resolved_requests:
        result["status"] = "partial"
    elif not available_repo:
        result["status"] = "repo_unavailable"
        result["unresolved"].append(
            "Stage 2 repository fetch requires --repo-root"
        )
    else:
        result["status"] = "unresolved"
    result["retrieved_files"] = sorted(
        {
            str(hit["path"])
            for hit in result["hits"]
            if hit.get("path") and not hit.get("seed_only")
        }
    )
    result["selected_files"] = list(result["retrieved_files"])
    result["scanned_files"] = scanned_files
    result["elapsed_seconds"] = round(time.time() - start, 4)
    return result


def _linkage_signature(loopback: dict[str, Any]) -> str:
    hits = loopback.get("hits", []) or []
    if not hits:
        return ""
    rows = []
    for hit in hits[:12]:
        rows.append(
            f"relation={hit.get('relation')}; directive="
            + ",".join(hit.get("directive_types", []) or [])
            + f"; anchor={hit.get('anchor')}; path={hit.get('path')}"
            + "; linkage="
            + ",".join(hit.get("linkage_reasons", []) or [])
        )
    return "\n".join(rows)


class Stage2Retriever:
    def __init__(self, config: Stage2Config) -> None:
        self.config = config
        self.config.validate()
        ensure_index(config)
        np = _require_numpy()
        index_path, meta_path = _index_paths(config.index_dir)
        self.header, self.profiles = _read_index_meta(meta_path)
        with np.load(index_path, allow_pickle=False) as loaded:
            self.vectors = np.asarray(loaded["vectors"], dtype=np.float32)
        if self.vectors.ndim != 2 or self.vectors.shape[0] != len(self.profiles):
            raise Stage2Error(
                f"Index vector/profile mismatch: vectors={self.vectors.shape}, "
                f"profiles={len(self.profiles)}"
            )
        self.backend = SentenceTransformerBackend(
            config.embedding_model,
            config.embedding_revision,
            config.embedding_device,
            config.query_prefix,
        )

    def retrieve(
        self,
        stage1: dict[str, Any],
        context_pack: dict[str, Any] | None,
        repo_root: Path | None,
        diff_text: str = "",
        consumer_flow_evidence: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        started = time.time()
        query = build_stage2_query(stage1, context_pack)
        query_vector = self.backend.encode_queries(
            [query["coarse_semantic_text"]]
        )[0]
        coarse_candidates: list[dict[str, Any]] = []
        for index, profile in enumerate(self.profiles):
            allowed, adjustment, metadata_result = _metadata_adjustment(
                query,
                profile,
                self.config,
            )
            semantic_score = _dot(query_vector, self.vectors[index])
            lexical_score, matched_signatures = _lexical_score(query, profile)
            fused = (
                (1.0 - self.config.lexical_weight) * semantic_score
                + self.config.lexical_weight * lexical_score
                + adjustment
            )
            candidate = {
                "profile_index": index,
                "profile_id": profile["profile_id"],
                "repo": profile["repo"],
                "mechanism_id": profile["mechanism_id"],
                "entry_ids": profile["entry_ids"],
                "semantic_score": round(semantic_score, 6),
                "lexical_score": round(lexical_score, 6),
                "metadata_adjustment": round(adjustment, 6),
                "metadata_result": metadata_result,
                "coarse_score": round(fused, 6),
                "matched_code_signatures": matched_signatures,
                "retrieval_mode": profile["retrieval_mode"],
                "retrieval_contract_status": profile["retrieval_contract_status"],
                "filtered": not allowed,
                "filter_reason": "language_hard_mismatch" if not allowed else None,
            }
            if allowed:
                coarse_candidates.append(candidate)

        coarse_candidates.sort(
            key=lambda item: (-item["coarse_score"], item["profile_id"])
        )
        coarse_candidates = [
            item
            for item in coarse_candidates
            if item["coarse_score"] >= self.config.coarse_threshold
        ][: self.config.coarse_top_k]

        loopbacks: list[dict[str, Any]] = []
        two_stage_candidates = [
            item
            for item in coarse_candidates
            if item["retrieval_mode"] == "two_stage"
        ][: self.config.max_loopback_candidates]
        loopback_by_profile: dict[str, dict[str, Any]] = {}
        for candidate in two_stage_candidates:
            profile = self.profiles[candidate["profile_index"]]
            loopback = execute_repository_fetch(
                profile,
                context_pack,
                diff_text,
                repo_root,
                self.config,
                consumer_flow_evidence=consumer_flow_evidence,
                executor=execute_loopback,
            )
            loopbacks.append(loopback)
            loopback_by_profile[candidate["profile_id"]] = loopback

        fine_candidate_refs: list[dict[str, Any]] = []
        for candidate in coarse_candidates:
            profile = self.profiles[candidate["profile_index"]]
            loopback = loopback_by_profile.get(candidate["profile_id"])
            linkage = _linkage_signature(loopback or {})
            fine_candidate_refs.append(
                {
                    "candidate": candidate,
                    "profile": profile,
                    "loopback": loopback,
                    "linkage": linkage,
                }
            )

        fine_candidates: list[dict[str, Any]] = []
        for ref in fine_candidate_refs:
            candidate = ref["candidate"]
            profile = ref["profile"]
            loopback = ref["loopback"]
            structural_score = 0.0
            selectable = True
            exclusion_reason = None
            if profile["retrieval_mode"] == "two_stage":
                if not loopback or loopback.get("status") != "resolved":
                    selectable = False
                    exclusion_reason = (
                        "two_stage_repository_fetch_"
                        + str((loopback or {}).get("status") or "not_executed")
                    )
                else:
                    request_results = loopback.get("request_results", []) or []
                    structural_score = (
                        sum(
                            item.get("status") == "resolved"
                            for item in request_results
                            if isinstance(item, dict)
                        )
                        / max(1, len(request_results))
                    )
                    if (
                        candidate["lexical_score"] <= 0.0
                        and candidate["semantic_score"]
                        < self.config.fine_semantic_floor_without_lexical
                    ):
                        selectable = False
                        exclusion_reason = (
                            "insufficient_independent_match_support"
                        )

            # Do not re-embed the candidate's own fetch_anchor into a
            # candidate-specific query.  That creates a circular
            # self-confirmation signal.  Fine ranking starts from the already
            # fused coarse score and adds only independently grounded
            # structural support.
            fine_score = 0.8 * candidate["coarse_score"] + 0.2 * structural_score
            fine_candidates.append(
                {
                    "profile_index": candidate["profile_index"],
                    "profile_id": candidate["profile_id"],
                    "repo": candidate["repo"],
                    "mechanism_id": candidate["mechanism_id"],
                    "entry_ids": candidate["entry_ids"],
                    "coarse_score": candidate["coarse_score"],
                    "fine_semantic_score": candidate["semantic_score"],
                    "lexical_score": candidate["lexical_score"],
                    "metadata_adjustment": candidate["metadata_adjustment"],
                    "structural_score": round(structural_score, 6),
                    "fine_score": round(fine_score, 6),
                    "retrieval_mode": profile["retrieval_mode"],
                    "selectable": selectable,
                    "exclusion_reason": exclusion_reason,
                    "linkage_signature": ref["linkage"],
                    "selection_reason": (
                        "coarse mechanism match plus grounded repository relation"
                        if selectable
                        else exclusion_reason
                    ),
                }
            )

        fine_candidates.sort(
            key=lambda item: (-item["fine_score"], item["profile_id"])
        )
        selected = [
            item
            for item in fine_candidates
            if item["selectable"]
            and item["fine_score"] >= self.config.fine_threshold
        ][: self.config.fine_top_k]

        injections: dict[str, list[dict[str, Any]]] = {
            "stage3": [],
            "stage4": [],
            "stage5": [],
        }
        selected_entries: list[dict[str, Any]] = []
        selected_mechanisms: list[dict[str, Any]] = []
        for item in selected:
            profile = self.profiles[item["profile_index"]]
            selected_mechanisms.append(
                {
                    key: value
                    for key, value in item.items()
                    if key != "profile_index"
                }
            )
            for entry in profile["entries"]:
                stage = _entry_stage(entry)
                if stage not in {3, 4, 5}:
                    continue
                selected_entries.append(entry)
                injections[f"stage{stage}"].append(
                    {
                        "id": entry.get("id"),
                        "repo": profile["repo"],
                        "mechanism_id": profile["mechanism_id"],
                        "stage": stage,
                        "trigger": entry.get("trigger"),
                        "content": entry.get("content"),
                        "provenance": entry.get("provenance"),
                    }
                )
        selected_repository_evidence = collect_repository_evidence(
            (item["profile_id"] for item in selected),
            loopbacks,
            max_items=12,
        )

        public_fine = [
            {key: value for key, value in item.items() if key != "profile_index"}
            for item in fine_candidates
        ]
        public_coarse = [
            {key: value for key, value in item.items() if key != "profile_index"}
            for item in coarse_candidates
        ]
        result = {
            "stage": 2,
            "name": "global_mechanism_retrieval",
            "status": "selected" if selected_mechanisms else "empty",
            "scope": "global_live_manifest_union",
            "query": query,
            "coarse_candidates": public_coarse,
            "repository_fetch": {
                "triggered": bool(loopbacks),
                "results": loopbacks,
                "unresolved": [
                    {
                        "profile_id": item["profile_id"],
                        "status": item.get("status"),
                        "reasons": item.get("unresolved", []),
                    }
                    for item in loopbacks
                    if item.get("status") != "resolved"
                ],
            },
            "selected_repository_evidence": {
                "version": REPOSITORY_EVIDENCE_VERSION,
                "retrieved_files": sorted(
                    {
                        str(hit.get("path"))
                        for loopback in loopbacks
                        for hit in loopback.get("hits", []) or []
                        if (
                            isinstance(hit, dict)
                            and hit.get("path")
                            and not hit.get("seed_only")
                        )
                    }
                ),
                "selected_files": sorted(
                    {
                        item["path"]
                        for item in selected_repository_evidence
                        if item.get("path")
                    }
                ),
                "prompt_included_files": sorted(
                    {
                        item["path"]
                        for item in selected_repository_evidence
                        if item.get("path")
                    }
                ),
                "evidence_count": len(selected_repository_evidence),
            },
            "fine_candidates": public_fine,
            "selected_mechanisms": selected_mechanisms,
            "injections": injections,
            "uncertainty": [
                (
                    "No mechanism met the final threshold; no KB was injected."
                )
            ]
            if not selected_mechanisms
            else (
                [
                    "Some coarse two_stage candidates were outside the configured "
                    "loopback budget and therefore could not be selected."
                ]
                if len(two_stage_candidates)
                < len(
                    [
                        item
                        for item in coarse_candidates
                        if item["retrieval_mode"] == "two_stage"
                    ]
                )
                else []
            ),
            "trace": {
                "index_schema_version": self.header.get("schema_version"),
                "corpus_hash": self.header.get("corpus_hash"),
                "profile_count": self.header.get("profile_count"),
                "entry_count": self.header.get("entry_count"),
                "active_repos": self.header.get("active_repos"),
                "embedding_model": self.header.get("embedding_model"),
                "embedding_revision": self.header.get("embedding_revision"),
                "query_builder_version": QUERY_BUILDER_VERSION,
                "retriever_version": RETRIEVER_VERSION,
                "language_mode": self.config.language_mode,
                "lexical_weight": self.config.lexical_weight,
                "coarse_top_k": self.config.coarse_top_k,
                "fine_top_k": self.config.fine_top_k,
                "coarse_threshold": self.config.coarse_threshold,
                "fine_threshold": self.config.fine_threshold,
                "fine_semantic_floor_without_lexical": (
                    self.config.fine_semantic_floor_without_lexical
                ),
                "fine_score_formula": "0.8*coarse_score + 0.2*structural_score",
                "max_loopback_candidates": self.config.max_loopback_candidates,
                "repository_evidence_version": REPOSITORY_EVIDENCE_VERSION,
            },
            "elapsed_seconds": round(time.time() - started, 4),
            # Internal hand-off consumed by the runner. It remains in the result
            # object only until the StageResult is constructed.
            "_selected_entries": selected_entries,
            "_repository_evidence": selected_repository_evidence,
            # Internal compatibility for the frozen fix3 development entry.
            # The fix4 entry removes this alias before persisting Stage 2.
            "_context_v2_additions": selected_repository_evidence,
        }
        return result


def _parsed_stage(result: dict[str, Any], stage_number: int) -> dict[str, Any] | None:
    for stage in result.get("stages", []) or []:
        if not isinstance(stage, dict):
            continue
        try:
            number = int(stage.get("stage"))
        except (TypeError, ValueError):
            continue
        if number == stage_number and isinstance(stage.get("parsed"), dict):
            return stage["parsed"]
    return None


def _load_stage2_rubrics(kb_root: Path) -> dict[str, dict[str, Any]]:
    rubrics: dict[str, dict[str, Any]] = {}
    for path in sorted((kb_root / "repos").glob("*/rubrics/*.stage_rubric.json")):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(value, dict) or not value.get("case_id"):
            continue
        stage_rubrics = value.get("stage_rubrics")
        if not isinstance(stage_rubrics, dict):
            continue
        stage2 = stage_rubrics.get("stage_2_kb_selection")
        if not isinstance(stage2, dict):
            continue
        case_id = str(value["case_id"])
        rubrics[case_id] = {
            "case_id": case_id,
            "repo": str(value.get("repo") or path.parents[1].name),
            "role": value.get("role"),
            "oracle": value.get("oracle"),
            "expected_mechanisms": _normalize_list(
                stage2.get("expected_mechanisms")
            ),
            "strict": bool(stage2.get("strict")),
            "path": str(path),
        }
    return rubrics


def evaluate_recorded_runs(
    retriever: Stage2Retriever,
    runs_root: Path,
    kb_root: Path,
    stage0_builder: Callable[[Path | None, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate retrieval using recorded no-KB Stage 1 outputs.

    Callers should normally provide the current fix3 ``stage0_builder`` so an
    old collector is not mistaken for the implementation under test.
    Recorded Stage 0 remains available as an explicit legacy diagnostic mode.
    """

    if not runs_root.is_dir():
        raise Stage2Error(f"RAG evaluation runs root not found: {runs_root}")
    rubrics = _load_stage2_rubrics(kb_root)
    live_profiles = {
        profile["profile_id"]
        for profile in retriever.profiles
    }
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    stage0_cache: dict[tuple[str, str, int, int], dict[str, Any]] = {}
    stage0_cache_hits = 0
    stage0_cache_misses = 0

    for path in sorted(runs_root.rglob("*.json")):
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(result, dict):
            continue
        metadata = result.get("metadata")
        if not isinstance(metadata, dict):
            continue
        case_id = str(metadata.get("pair_id") or "").strip()
        if not case_id or case_id not in rubrics:
            continue
        rubric = rubrics[case_id]
        expected_profiles = [
            f"{rubric['repo']}:{mechanism_id}"
            for mechanism_id in rubric["expected_mechanisms"]
        ]
        missing_ground_truth = [
            profile_id
            for profile_id in expected_profiles
            if profile_id not in live_profiles
        ]
        if missing_ground_truth:
            skipped.append(
                {
                    "case_id": case_id,
                    "run_path": str(path),
                    "reason": "expected mechanism is not in the live corpus",
                    "missing_profiles": missing_ground_truth,
                    "rubric": rubric["path"],
                }
            )
            continue
        if not expected_profiles and not rubric["strict"]:
            skipped.append(
                {
                    "case_id": case_id,
                    "run_path": str(path),
                    "reason": "pending/non-strict rubric has no retrieval ground truth",
                    "rubric": rubric["path"],
                }
            )
            continue

        stage0 = _parsed_stage(result, 0)
        stage1 = _parsed_stage(result, 1)
        if stage1 is None:
            skipped.append(
                {
                    "case_id": case_id,
                    "run_path": str(path),
                    "reason": "recorded run has no parsed Stage 1 output",
                }
            )
            continue
        repo_root_value = metadata.get("repo_root")
        repo_root = Path(str(repo_root_value)).resolve() if repo_root_value else None
        if repo_root is not None and not repo_root.is_dir():
            repo_root = None
        stage0_source = "recorded"
        diff_text = ""
        if stage0_builder is not None:
            diff_path_value = metadata.get("diff_file")
            diff_path = (
                Path(str(diff_path_value)).resolve()
                if diff_path_value
                else None
            )
            if diff_path is None or not diff_path.is_file():
                skipped.append(
                    {
                        "case_id": case_id,
                        "run_path": str(path),
                        "reason": (
                            "current Stage 0 rebuild requested but diff_file "
                            "is unavailable"
                        ),
                        "diff_file": str(diff_path) if diff_path else None,
                    }
                )
                continue
            try:
                diff_stat = diff_path.stat()
                diff_text = diff_path.read_text(
                    encoding="utf-8",
                    errors="replace",
                )
            except OSError as exc:
                skipped.append(
                    {
                        "case_id": case_id,
                        "run_path": str(path),
                        "reason": (
                            "cannot stat diff for current Stage 0 rebuild: "
                            f"{exc}"
                        ),
                    }
                )
                continue
            cache_key = (
                str(repo_root) if repo_root else "",
                str(diff_path),
                int(diff_stat.st_mtime_ns),
                int(diff_stat.st_size),
            )
            if cache_key in stage0_cache:
                stage0 = stage0_cache[cache_key]
                stage0_cache_hits += 1
            else:
                stage0 = stage0_builder(repo_root, diff_text)
                stage0_cache[cache_key] = stage0
                stage0_cache_misses += 1
            stage0_source = "current_fix3_rebuild"
        retrieved = retriever.retrieve(
            stage1,
            stage0,
            repo_root,
            diff_text=diff_text,
        )
        retrieved.pop("_selected_entries", None)
        retrieved.pop("_repository_evidence", None)
        retrieved.pop("_context_v2_additions", None)
        coarse_profiles = [
            str(item.get("profile_id"))
            for item in retrieved.get("coarse_candidates", []) or []
            if isinstance(item, dict)
        ]
        selected_profiles = [
            str(item.get("profile_id"))
            for item in retrieved.get("selected_mechanisms", []) or []
            if isinstance(item, dict)
        ]
        expected_set = set(expected_profiles)
        coarse_hits = [
            profile_id
            for profile_id in coarse_profiles
            if profile_id in expected_set
        ]
        selected_hits = [
            profile_id
            for profile_id in selected_profiles
            if profile_id in expected_set
        ]
        first_rank = next(
            (
                index + 1
                for index, profile_id in enumerate(coarse_profiles)
                if profile_id in expected_set
            ),
            None,
        )
        rows.append(
            {
                "case_id": case_id,
                "run_path": str(path),
                "role": rubric["role"],
                "oracle": rubric["oracle"],
                "expected_profiles": expected_profiles,
                "coarse_profiles": coarse_profiles,
                "selected_profiles": selected_profiles,
                "coarse_hit": bool(coarse_hits),
                "selected_hit": bool(selected_hits),
                "first_relevant_rank": first_rank,
                "reciprocal_rank": 1.0 / first_rank if first_rank else 0.0,
                "selected_precision": (
                    len(selected_hits) / len(selected_profiles)
                    if selected_profiles
                    else 1.0
                    if not expected_profiles
                    else 0.0
                ),
                "false_hit": not expected_profiles and bool(selected_profiles),
                "query_hash": retrieved.get("query", {}).get("query_hash"),
                "recorded_pipeline_version": metadata.get(
                    "pipeline_implementation_version"
                ),
                "stage0_source": stage0_source,
                "repository_fetch_statuses": [
                    {
                        "profile_id": item.get("profile_id"),
                        "status": item.get("status"),
                        "retrieved_files": item.get("retrieved_files", []),
                    }
                    for item in retrieved.get("repository_fetch", {}).get("results", []) or []
                    if isinstance(item, dict)
                ],
                "fine_candidates": retrieved.get("fine_candidates", []),
                "selected_repository_evidence": retrieved.get(
                    "selected_repository_evidence",
                    {},
                ),
            }
        )

    positive = [row for row in rows if row["expected_profiles"]]
    negative = [row for row in rows if not row["expected_profiles"]]
    profile_count = len(retriever.profiles)
    coarse_k = retriever.config.coarse_top_k
    metrics = {
        "evaluated_runs": len(rows),
        "positive_runs": len(positive),
        "negative_runs": len(negative),
        "coarse_recall_at_k": (
            sum(bool(row["coarse_hit"]) for row in positive) / len(positive)
            if positive
            else None
        ),
        "selected_recall": (
            sum(bool(row["selected_hit"]) for row in positive) / len(positive)
            if positive
            else None
        ),
        "mrr": (
            sum(float(row["reciprocal_rank"]) for row in positive) / len(positive)
            if positive
            else None
        ),
        "mean_selected_precision": (
            sum(float(row["selected_precision"]) for row in rows) / len(rows)
            if rows
            else None
        ),
        "false_hit_rate": (
            sum(bool(row["false_hit"]) for row in negative) / len(negative)
            if negative
            else None
        ),
        "abstain_rate": (
            sum(not row["selected_profiles"] for row in rows) / len(rows)
            if rows
            else None
        ),
        "random_recall_at_k_reference": (
            min(coarse_k, profile_count) / profile_count
            if profile_count
            else None
        ),
    }
    return {
        "schema_version": "malpr-stage2-eval-v1",
        "created_at": _utc_now(),
        "runs_root": str(runs_root.resolve()),
        "kb_root": str(kb_root.resolve()),
        "scope": "global_live_manifest_union",
        "stage0_source": (
            "current_fix3_rebuild" if stage0_builder is not None else "recorded"
        ),
        "trace": {
            "corpus_hash": retriever.header.get("corpus_hash"),
            "embedding_model": retriever.header.get("embedding_model"),
            "embedding_revision": retriever.header.get("embedding_revision"),
            "profile_count": profile_count,
            "coarse_top_k": coarse_k,
            "fine_top_k": retriever.config.fine_top_k,
            "coarse_threshold": retriever.config.coarse_threshold,
            "fine_threshold": retriever.config.fine_threshold,
            "fine_semantic_floor_without_lexical": (
                retriever.config.fine_semantic_floor_without_lexical
            ),
            "max_loopback_candidates": retriever.config.max_loopback_candidates,
            "fine_score_formula": "0.8*coarse_score + 0.2*structural_score",
            "stage0_cache_hits": stage0_cache_hits,
            "stage0_cache_misses": stage0_cache_misses,
        },
        "metrics": metrics,
        "rows": rows,
        "skipped": skipped,
        "limitations": [
            (
                "Recorded legacy Stage 1 summaries may contain a case-derived "
                "fallback title. Treat these metrics as retrieval smoke tests, "
                "not cross-PR generalization evidence."
            ),
            (
                "A trigger distilled from the same case as its query creates "
                "same-source leakage. Report cross-PR/paraphrase evaluation separately."
            ),
        ],
    }
