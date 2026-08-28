#!/usr/bin/env python3
from __future__ import annotations

import dataclasses
import json
import math
import os
import re
import sys
import tempfile

from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, NamedTuple

# ==========================================================================
# malpr_fixes   (suffix __f1)
# ==========================================================================
#
# `run_pipeline.py` / `stage2_retrieval.py` / `stage2_repository_fetch.py`
#
# --------------------------------
#
#
#
#             MALPR_FETCH_TOUCHED_POLICY=report_only
#
#
# --------------------------
#
# ----
#     import run_pipeline as pipeline
#     import stage2_retrieval as s2
#     import malpr_fixes
#     malpr_fixes.install(pipeline, s2)
#     pipeline.main()
#
# --------------------
# --------------------------------------------------------------------------
FIXES_VERSION = "malpr-fixes-v1 (E/F/G/H + verdict-divergence-visibility)"
# ============================================================================
# ============================================================================
LANGUAGE_KEYWORDS = frozenset(
    w.lower()
    for w in """
    func function fn def lambda class struct interface enum trait impl type typedef
    package import from require include using namespace module export default
    return yield await async defer go chan select switch case break continue
    for while loop range each foreach do then else elif elseif end
    if unless try catch except finally throw throws raise panic recover ensure
    var let const static final readonly mutable volatile register extern inline
    public private protected internal abstract virtual override sealed partial
    new delete this self super base nil null none nullptr undefined void
    true false and or not xor is in as of with match when where
    int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 byte rune
    float float32 float64 double long short signed unsigned bool boolean
    str string char text bytes list dict set map array slice tuple vector
    object any unknown never number bigint symbol
    error err exception result option some ok none
    args kwargs params param arg value val item items data
    """.split()
)
def _looks_like_keyword(symbol: str) -> bool:
    return symbol.strip().lower() in LANGUAGE_KEYWORDS
_HUNK_HEADER_RE = re.compile(r"^@@[^@]*@@\s*(.+)$")
_ENCLOSING_PATTERNS = [
    re.compile(r"\b(?:pub(?:\([^)]*\))?\s+|pub\s+)?(?:(?:async|unsafe|const)\s+)*"
               r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]"),
    re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"\b(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
    re.compile(r"\b(?:class|struct|interface|impl|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]"),
    re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\("),
]
def enclosing_names_from_hunk_headers(diff_text: str, limit: int = 20) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for line in (diff_text or "").splitlines():
        m = _HUNK_HEADER_RE.match(line)
        if not m:
            continue
        ctx = m.group(1).strip()
        for pattern in _ENCLOSING_PATTERNS:
            hit = pattern.search(ctx)
            if not hit:
                continue
            name = hit.group(1)
            if len(name) < 3 or _looks_like_keyword(name) or name in seen:
                continue
            seen.add(name)
            out.append(name)
            break
        if len(out) >= limit:
            break
    return out
def make_symbol_extractor(original):

    def extract(diff_text: str, limit: int = 80) -> list[str]:
        raw = original(diff_text, limit=max(limit * 3, limit + 40))
        kept: list[str] = []
        dropped: list[str] = []
        for sym in raw:
            (dropped if _looks_like_keyword(sym) else kept).append(sym)
        if dropped:
            print(
                f"    [fix-E] discarded language keywords during symbol extraction {dropped[:8]}"
                f"{' …' if len(dropped) > 8 else ''}"
                f" (kept {len(kept)})",
                flush=True,
            )

        recovered = [n for n in enclosing_names_from_hunk_headers(diff_text) if n not in kept]
        if recovered:
            kept.extend(recovered)
            print(
                f"    [fix-E] recovered enclosing symbols from hunk headers {recovered[:8]}"
                f"{' …' if len(recovered) > 8 else ''}",
                flush=True,
            )
        return kept[:limit]

    extract.__name__ = "extract_changed_symbols_from_diff__fixE"
    extract._malpr_original = original  # type: ignore[attr-defined]
    return extract
# ============================================================================
# ============================================================================
def make_symbol_reference_collector(pipeline_mod):

    iter_repo_code_files = pipeline_mod.iter_repo_code_files
    read_text_safely = pipeline_mod.read_text_safely
    relpath = pipeline_mod.relpath

    df_scan_limit = int(os.environ.get("MALPR_DF_SCAN_LIMIT", "500"))
    df_ratio_drop = float(os.environ.get("MALPR_DF_RATIO_DROP", "0.20"))

    def collect(
        repo_root: Path,
        symbols: list[str],
        touched_files: list[str],
        max_files: int = 24,
        max_matches_per_file: int = 8,
        max_symbols: int = 60,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        env_max_files = os.environ.get("MALPR_SYMREF_MAX_FILES")
        if env_max_files:
            max_files = int(env_max_files)

        eligible = [s for s in symbols if len(s) >= 3]
        keyword_dropped = [s for s in eligible if _looks_like_keyword(s)]
        eligible = [s for s in eligible if not _looks_like_keyword(s)]

        scan = eligible[:max_symbols]
        budget_dropped = eligible[max_symbols:]

        meta: dict[str, Any] = {
            "scanned_symbols": len(scan),
            "dropped_symbols": budget_dropped,
            "file_cap_hit": False,
            "fix_version": FIXES_VERSION,
            "keyword_dropped_symbols": keyword_dropped,
            "df_scan_limit": df_scan_limit,
            "df_ratio_drop": df_ratio_drop,
            "df_scanned_files": 0,
            "df_dropped_symbols": [],
            "symbol_document_frequency": {},
            "ranked": True,
            "files_before_rank": 0,
        }
        if not scan:
            return [], meta

        touched = {str(t).replace("\\", "/") for t in touched_files}
        touched_dirs = {str(Path(t).parent).replace("\\", "/") for t in touched}
        compiled = [(s, re.compile(rf"\b{re.escape(s)}\b")) for s in scan]

        buffered: list[dict[str, Any]] = []
        doc_freq: dict[str, int] = {s: 0 for s in scan}
        scanned_files = 0

        for path in iter_repo_code_files(repo_root):
            if scanned_files >= df_scan_limit:
                meta["file_cap_hit"] = True
                break
            rel = relpath(path, repo_root).replace("\\", "/")
            if rel in touched:
                continue
            text = read_text_safely(path, max_chars=120000)
            if not text:
                continue
            scanned_files += 1

            present = [(s, p) for s, p in compiled if s in text]
            if not present:
                continue
            for sym, _ in present:
                doc_freq[sym] += 1

            matches: list[dict[str, Any]] = []
            truncated = False
            for line_no, line in enumerate(text.splitlines(), start=1):
                hit = [s for s, p in present if p.search(line)]
                if not hit:
                    continue
                matches.append({"line": line_no, "symbols": hit[:4], "text": line.strip()[:220]})
                if len(matches) >= max_matches_per_file:
                    truncated = True
                    break
            if matches:
                buffered.append({"path": rel, "matches": matches, "matches_truncated": truncated})

        meta["df_scanned_files"] = scanned_files
        meta["files_before_rank"] = len(buffered)

        survivors = set(scan)
        if scanned_files > 0:
            noisy = {
                s
                for s in scan
                if doc_freq[s] / scanned_files > df_ratio_drop and doc_freq[s] > 1
            }
            if noisy and len(noisy) == len(scan):
                keep_n = min(3, len(scan))
                keepers = sorted(scan, key=lambda s: doc_freq[s])[:keep_n]
                noisy -= set(keepers)
            survivors = set(scan) - noisy
            meta["df_dropped_symbols"] = sorted(
                noisy, key=lambda s: -doc_freq[s]
            )
        meta["symbol_document_frequency"] = {
            s: doc_freq[s] for s in sorted(scan, key=lambda x: -doc_freq[x])
        }

        if meta["df_dropped_symbols"]:
            print(
                f"    [fix-E] document-frequency filter discarded high-frequency symbols "
                f"{[(s, doc_freq[s]) for s in meta['df_dropped_symbols'][:6]]}"
                f" (scanned {scanned_files} files; threshold {df_ratio_drop:.0%})",
                flush=True,
            )

        def idf(sym: str) -> float:
            return math.log((scanned_files + 1) / (doc_freq.get(sym, 0) + 1)) + 1.0

        scored: list[tuple[float, dict[str, Any]]] = []
        for entry in buffered:
            kept_matches = []
            for m in entry["matches"]:
                syms = [s for s in m["symbols"] if s in survivors]
                if syms:
                    kept_matches.append({**m, "symbols": syms})
            if not kept_matches:
                continue
            matched_syms = {s for m in kept_matches for s in m["symbols"]}
            score = sum(idf(s) for s in matched_syms)
            score *= 1.0 + 0.4 * math.log(1 + len(kept_matches))
            parent = str(Path(entry["path"]).parent).replace("\\", "/")
            if parent in touched_dirs:
                score *= 1.5
            scored.append(
                (
                    score,
                    {
                        "path": entry["path"],
                        "matches": kept_matches,
                        "matches_truncated": entry["matches_truncated"],
                        "relevance_score": round(score, 4),
                        "matched_symbols": sorted(matched_syms),
                    },
                )
            )

        scored.sort(key=lambda pair: -pair[0])
        results = [item for _, item in scored[:max_files]]
        meta["files_after_rank"] = len(results)
        meta["files_dropped_by_rank"] = max(0, len(scored) - len(results))
        return results, meta

    collect.__name__ = "collect_symbol_references__fixEF"
    return collect
# ============================================================================
# ============================================================================
def _norm__f1(p: Any) -> str:
    return str(p or "").replace("\\", "/").strip().lstrip("./")
def _context_paths(stage0b_context: dict[str, Any] | None) -> set[str]:
    ctx = stage0b_context or {}
    out: set[str] = set()
    for key in ("related_file_excerpts", "symbol_reference_context"):
        for item in ctx.get(key, []) or []:
            if isinstance(item, dict):
                out.add(_norm__f1(item.get("path")))
    return {p for p in out if p}
def _apply_touched_exclusion(
    result: dict[str, Any], stage0b_context: dict[str, Any] | None
) -> dict[str, Any]:
    policy = os.environ.get("MALPR_FETCH_TOUCHED_POLICY", "drop").strip().lower()
    ctx = stage0b_context or {}
    touched = {_norm__f1(t) for t in (ctx.get("touched_files") or [])}
    touched = {t for t in touched if t}
    if not touched:
        return result

    already = _context_paths(ctx)
    hits = list(result.get("hits") or [])
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []

    for hit in hits:
        if not isinstance(hit, dict):
            kept.append(hit)
            continue
        path = _norm__f1(hit.get("path"))
        if path in touched:
            dropped.append(
                {
                    "path": hit.get("path"),
                    "anchor": hit.get("anchor"),
                    "directive_types": hit.get("directive_types", []),
                    "request_index": hit.get("request_index"),
                    "reason": "hit_is_touched_file_zero_new_information",
                }
            )
            continue
        if path in already:
            hit = {**hit, "already_in_stage0b_context": True}
        kept.append(hit)

    audit = {
        "version": "malpr-fix-G-v1",
        "policy": policy,
        "touched_files": sorted(touched),
        "hits_before": len(hits),
        "hits_after": len(kept) if policy == "drop" else len(hits),
        "dropped_hits": dropped,
        "status_before": result.get("status"),
        "status_after": result.get("status"),
    }

    if not dropped or policy != "drop":
        result = dict(result)
        result["touched_exclusion"] = audit
        return result

    result = dict(result)
    result["hits"] = kept

    surviving_by_request: dict[Any, int] = {}
    for hit in kept:
        if isinstance(hit, dict):
            idx = hit.get("request_index")
            surviving_by_request[idx] = surviving_by_request.get(idx, 0) + 1

    new_request_results = []
    for item in result.get("request_results") or []:
        if not isinstance(item, dict):
            new_request_results.append(item)
            continue
        item = dict(item)
        idx = item.get("request_index")
        n = surviving_by_request.get(idx, 0)
        if item.get("status") == "resolved" and n == 0:
            item["status"] = "unresolved_touched_only"
            item["unresolved_reason"] = (
                "every hit for this request was the touched file itself; "
                "a caller/consumer/sibling query that only matches the changed "
                "file contributes no information beyond Stage 0B"
            )
        item["hit_count"] = n
        item["literal_hit_count"] = min(item.get("literal_hit_count", n) or 0, n)
        item["dynamic_hit_count"] = max(0, n - (item.get("literal_hit_count") or 0))
        new_request_results.append(item)
    if new_request_results:
        result["request_results"] = new_request_results

    if result.get("status") == "resolved":
        any_resolved = any(
            isinstance(i, dict) and i.get("status") == "resolved"
            for i in (result.get("request_results") or [])
        )
        if not any_resolved:
            result["status"] = "unresolved_touched_only"

    audit["status_after"] = result.get("status")
    audit["hits_after"] = len(kept)
    result["touched_exclusion"] = audit

    print(
        f"    [fix-G] discarded {len(dropped)} touched-file self-hits "
        f"({', '.join(sorted({str(d['path']) for d in dropped}))}); "
        f"status {audit['status_before']} -> {audit['status_after']}",
        flush=True,
    )
    return result
def make_patched_repository_fetch(original):
    def patched(profile, stage0b_context, diff_text, repo_root, config, **kwargs):
        result = original(profile, stage0b_context, diff_text, repo_root, config, **kwargs)
        try:
            return _apply_touched_exclusion(result, stage0b_context)
        except Exception as exc:
            print(f"    [fix-G] exclusion failed; using the original result: {exc}", flush=True)
            return result

    patched.__name__ = "execute_repository_fetch__fixG"
    patched._malpr_original = original  # type: ignore[attr-defined]
    return patched
# ============================================================================
# ============================================================================
_VERDICT_RE = re.compile(r"\b(BLOCK|REQUEST_CHANGES|COMMENT|APPROVE)\b")
_VERDICT_LINE_RE = re.compile(
    r"(?im)^[#>\-\s]*\*{0,2}\s*(?:final\s+)?verdict\s*\*{0,2}\s*[:：]\s*\*{0,2}\s*"
    r"(BLOCK|REQUEST_CHANGES|COMMENT|APPROVE)\b"
)
def extract_stated_verdict(text: str) -> tuple[str | None, str]:
    if not text:
        return None, "empty"
    m = _VERDICT_LINE_RE.search(text)
    if m:
        return m.group(1), "verdict_line"
    m = _VERDICT_RE.search(text)
    if m:
        return m.group(1), "first_keyword_anywhere"
    return None, "not_found"
def make_patched_run_stage(original):
    def patched(*args, **kwargs):
        res = original(*args, **kwargs)
        try:
            raw = res.raw_response or ""
            usage = dict(res.usage or {})
            usage.setdefault("response_chars", len(raw))
            usage.setdefault("response_tokens_rough", len(raw) // 4)
            if res.prompt_chars is not None:
                usage.setdefault("prompt_chars", res.prompt_chars)
                usage.setdefault("prompt_tokens_rough", res.prompt_tokens_rough)
            usage.setdefault("usage_source", "estimated_chars_div_4" if not (res.usage or {}) else "provider")
            res.usage = usage
        except Exception:
            pass
        return res

    patched.__name__ = "run_stage__fixH"
    patched._malpr_original = original  # type: ignore[attr-defined]
    return patched
def make_patched_finalize(original):
    def patched(pipeline, verbose: bool = False):
        result = original(pipeline, verbose)
        try:
            est_in = est_out = 0
            for st in result.stages:
                usage = st.usage or {}
                est_in += int(usage.get("prompt_tokens_rough") or 0)
                est_out += int(usage.get("response_tokens_rough") or 0)
            totals = dict(result.total_tokens or {})
            totals["input_estimated"] = est_in
            totals["output_estimated"] = est_out
            totals["estimation_basis"] = "chars//4; provider returned no usage on this route"
            totals["fix_version"] = FIXES_VERSION
            result.total_tokens = totals

            stage5 = next((s for s in result.stages if s.stage == 5), None)
            if stage5 is not None:
                stated, source = extract_stated_verdict(stage5.raw_response or "")
                final = result.final_verdict
                record = {
                    "stated_in_prose": stated,
                    "extraction_source": source,
                    "final_verdict": final,
                    "diverged": bool(stated and final and stated != final),
                    "guard_note": stage5.note,
                }
                usage = dict(stage5.usage or {})
                usage["verdict_divergence"] = record
                stage5.usage = usage
                if record["diverged"]:
                    print(
                        f"    [fix-H] verdict divergence: prose declared {stated}; "
                        f"recorded as {final} (score R from the prose and D from final)",
                        flush=True,
                    )
            if verbose:
                print(
                    f"    [fix-H] estimated tokens: {est_in} in / {est_out} out "
                    f"(chars//4; this route does not return actual usage)",
                    flush=True,
                )
        except Exception as exc:
            print(f"    [fix-H] usage accounting failed; continuing: {exc}", flush=True)
        return result

    patched.__name__ = "_finalize_pipeline__fixH"
    patched._malpr_original = original  # type: ignore[attr-defined]
    return patched
# ============================================================================
# ============================================================================
def install__f1(pipeline_mod, stage2_retrieval_mod=None, *, verbose: bool = True) -> dict[str, bool]:
    applied: dict[str, bool] = {}

    if hasattr(pipeline_mod, "extract_changed_symbols_from_diff"):
        pipeline_mod.extract_changed_symbols_from_diff = make_symbol_extractor(
            pipeline_mod.extract_changed_symbols_from_diff
        )
        applied["E_symbol_extractor"] = True

    if hasattr(pipeline_mod, "collect_symbol_references"):
        pipeline_mod.collect_symbol_references = make_symbol_reference_collector(pipeline_mod)
        applied["EF_symbol_references"] = True

    if stage2_retrieval_mod is not None and hasattr(
        stage2_retrieval_mod, "execute_repository_fetch"
    ):
        stage2_retrieval_mod.execute_repository_fetch = make_patched_repository_fetch(
            stage2_retrieval_mod.execute_repository_fetch
        )
        applied["G_touched_exclusion"] = True

    if hasattr(pipeline_mod, "run_stage"):
        pipeline_mod.run_stage = make_patched_run_stage(pipeline_mod.run_stage)
        applied["H_stage_usage"] = True
    if hasattr(pipeline_mod, "_finalize_pipeline"):
        pipeline_mod._finalize_pipeline = make_patched_finalize(pipeline_mod._finalize_pipeline)
        applied["H_totals_and_verdict_visibility"] = True

    if verbose:
        print(f"[malpr_fixes] {FIXES_VERSION}")
        for name, ok in applied.items():
            print(f"[malpr_fixes]   ✓ {name}")
        missing = {
            "E_symbol_extractor",
            "EF_symbol_references",
            "G_touched_exclusion",
            "H_stage_usage",
            "H_totals_and_verdict_visibility",
        } - set(applied)
        for name in sorted(missing):
            print(f"[malpr_fixes]   ✗ {name} -- target symbol not found; not applied")
    return applied

# ==========================================================================
# malpr_fixes2   (suffix __f2)
# ==========================================================================
# Recover structurally relevant evidence that Stage 0B already collected when a
# typed Stage 2 repository fetch would otherwise omit or duplicate it.
#
#     caller-source    upstream_callers / importer_excerpts / upstream_producers
#     consumer-sink    cross_file_callees / consumer_callees / verified_consumers
#     sibling-endpoint contrast_siblings / coemitter_siblings /
#                      sibling_anchor_contrast / peer_class_map
#     guard-def        callee_excerpts / contract_references
# --------------------------------------------------------------------------
FIXES2_VERSION = "malpr-fixes2-v1 (I: loopback stage0b rescue)"
DIRECTIVE_SOURCES: dict[str, list[str]] = {
    "caller-source": ["upstream_callers", "importer_excerpts", "upstream_producers"],
    "consumer-sink": ["cross_file_callees", "consumer_callees", "verified_consumers"],
    "sibling-endpoint": [
        "contrast_siblings",
        "coemitter_siblings",
        "sibling_anchor_contrast",
        "peer_class_map",
    ],
    "guard-def": ["callee_excerpts", "contract_references"],
}
GENERIC_SOURCES = ["symbol_reference_context"]
_NAME_KEYS = (
    "caller", "callee", "symbol", "name", "anchor", "class",
    "producer", "consumer", "importer", "sibling", "target",
)
def _norm__f2(p: Any) -> str:
    return str(p or "").replace("\\", "/").strip().lstrip("./")
def _entry_names(entry: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for key in _NAME_KEYS:
        val = entry.get(key)
        if isinstance(val, str) and val:
            names.add(val)
        elif isinstance(val, list):
            names.update(str(v) for v in val if isinstance(v, str))
    for val in entry.get("matched_symbols", []) or []:
        if isinstance(val, str):
            names.add(val)
    for cls in entry.get("classes", []) or []:
        if isinstance(cls, dict):
            if isinstance(cls.get("class"), str):
                names.add(cls["class"])
            names.update(b for b in (cls.get("bases") or []) if isinstance(b, str))
            names.update(d for d in (cls.get("decorators") or []) if isinstance(d, str))
    return names
def _entry_text(entry: dict[str, Any]) -> str:
    parts = [str(entry.get("excerpt") or "")]
    for m in entry.get("matches", []) or []:
        if isinstance(m, dict):
            parts.append(str(m.get("text") or ""))
    return "\n".join(parts)
def _synth_excerpt(entry: dict[str, Any], field: str) -> str:
    bits: list[str] = []
    for cls in entry.get("classes", []) or []:
        if not isinstance(cls, dict):
            continue
        bases = ", ".join(b for b in (cls.get("bases") or []) if isinstance(b, str)) or "-"
        decos = ", ".join(d for d in (cls.get("decorators") or []) if isinstance(d, str))
        line = f"class {cls.get('class')} (bases: {bases}"
        if decos:
            line += f"; decorators: {decos}"
        bits.append(line + ")")
    for key in ("caller", "callee", "symbol", "name", "sibling", "target", "producer", "consumer", "from"):
        val = entry.get(key)
        if isinstance(val, str) and val:
            bits.append(f"{key}: {val}")
    if not bits:
        return ""
    return f"[stage0b:{field}] {entry.get('path')}\n" + "\n".join(bits)
def _anchor_matches(
    entry: dict[str, Any],
    anchors: list[str],
    touched: set[str],
    directive: str,
) -> tuple[bool, str]:
    if directive == "consumer-sink":
        origin = _norm__f2(entry.get("from"))
        if origin and origin in touched:
            return True, f"downstream_of_touched_file:{entry.get('from')}"

    if not anchors:
        return True, "no_anchor_constraint"
    names = _entry_names(entry)
    for anchor in anchors:
        if anchor in names:
            return True, f"anchor_in_structural_field:{anchor}"
    text = _entry_text(entry)
    for anchor in anchors:
        if anchor and anchor in text:
            return True, f"anchor_in_excerpt:{anchor}"
    return False, ""
def _iter_stage0b_entries(ctx: dict[str, Any], directive: str):
    fields = DIRECTIVE_SOURCES.get(directive, []) + GENERIC_SOURCES
    for field in fields:
        for entry in ctx.get(field, []) or []:
            if isinstance(entry, dict) and entry.get("path"):
                yield field, entry
def _build_rescue_hits(
    request: dict[str, Any],
    ctx: dict[str, Any],
    touched: set[str],
    max_hits: int,
) -> list[dict[str, Any]]:
    directive = str(request.get("type") or "").strip()
    anchors = [a for a in (request.get("anchors") or []) if isinstance(a, str)]
    idx = request.get("request_index")
    entry_id = request.get("entry_id")

    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for field, entry in _iter_stage0b_entries(ctx, directive):
        if len(hits) >= max_hits:
            break
        path = _norm__f2(entry.get("path"))
        if not path or path in touched:
            continue
        ok, why = _anchor_matches(entry, anchors, touched, directive)
        if not ok:
            continue
        key = (path, why)
        if key in seen:
            continue
        seen.add(key)

        excerpt = (_entry_text(entry) or "").strip() or _synth_excerpt(entry, field).strip()
        if not excerpt:
            continue
        hits.append(
            {
                "request_index": idx,
                "entry_id": entry_id,
                "stage": request.get("stage"),
                "path": entry.get("path"),
                "anchor": anchors[0] if anchors else None,
                "anchor_origin": "stage0b_first_pass",
                "anchor_source": field,
                "directive_types": [directive] if directive else [],
                "relation": "stage0b_structural_evidence",
                "linkage_reasons": [
                    f"recovered_from_stage0b_field:{field}",
                    why,
                ],
                "excerpt": excerpt[:4000],
                "rescued_by": FIXES2_VERSION,
            }
        )
    return hits
def _apply_loopback_rescue(result: dict[str, Any], stage0b_context: dict[str, Any] | None) -> dict[str, Any]:
    mode = os.environ.get("MALPR_LOOPBACK_RESCUE", "on").strip().lower()
    if mode in {"off", "0", "false", "no"}:
        return result
    max_hits = int(os.environ.get("MALPR_RESCUE_MAX_HITS", "4"))

    ctx = stage0b_context or {}
    touched = {_norm__f2(t) for t in (ctx.get("touched_files") or [])}
    touched = {t for t in touched if t}

    requests = result.get("requests") or result.get("request_specs") or []
    request_results = list(result.get("request_results") or [])
    if not request_results:
        return result

    by_index: dict[Any, dict[str, Any]] = {}
    for req in requests:
        if isinstance(req, dict):
            by_index[req.get("request_index", len(by_index))] = req
    if not by_index:
        for i, req in enumerate(requests):
            if isinstance(req, dict):
                by_index[i] = {**req, "request_index": i}

    existing_hits = list(result.get("hits") or [])
    new_hits: list[dict[str, Any]] = []
    audit: list[dict[str, Any]] = []
    changed = False

    for i, item in enumerate(request_results):
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "")
        if status == "resolved":
            continue
        idx = item.get("request_index", i)
        req = by_index.get(idx) or {"request_index": idx, "type": item.get("type"), "anchors": item.get("anchors")}
        req = {**req}
        req.setdefault("type", item.get("type"))
        req.setdefault("anchors", item.get("anchors") or [])
        req.setdefault("entry_id", item.get("entry_id"))
        req.setdefault("stage", item.get("stage"))

        rescued = _build_rescue_hits(req, ctx, touched, max_hits)
        record = {
            "request_index": idx,
            "directive": req.get("type"),
            "anchors": req.get("anchors"),
            "status_before": status,
            "rescued_hits": len(rescued),
            "rescued_paths": [h["path"] for h in rescued],
            "sources": sorted({h["anchor_source"] for h in rescued}),
        }
        if not rescued:
            record["status_after"] = status
            audit.append(record)
            continue

        new_hits.extend(rescued)
        if mode == "report_only":
            record["status_after"] = status
            record["note"] = "report_only: evidence found but status unchanged"
        else:
            item = dict(item)
            item["status"] = "resolved"
            item["resolution_source"] = "stage0b_first_pass"
            item["rescued_hit_count"] = len(rescued)
            item["hit_count"] = int(item.get("hit_count") or 0) + len(rescued)
            request_results[i] = item
            record["status_after"] = "resolved"
            changed = True
        audit.append(record)

    if not audit:
        return result

    result = dict(result)
    if new_hits:
        result["hits"] = existing_hits + new_hits
    result["request_results"] = request_results

    if changed and result.get("status") != "resolved":
        if any(isinstance(i, dict) and i.get("status") == "resolved" for i in request_results):
            result["status_before_rescue"] = result.get("status")
            result["status"] = "resolved"
            result["resolution_source"] = "stage0b_first_pass"

    total_rescued = sum(a["rescued_hits"] for a in audit)
    result["loopback_rescue"] = {
        "version": FIXES2_VERSION,
        "mode": mode,
        "requests": audit,
        "total_rescued_hits": total_rescued,
        "loopback_second_pass_needed": bool(total_rescued == 0),
        "note": (
            "evidence came from the Stage 0B first pass; the loopback second pass added nothing"
            if total_rescued
            else "no usable evidence found in the Stage 0B first pass"
        ),
    }

    if total_rescued:
        paths = sorted({p for a in audit for p in a["rescued_paths"]})
        print(
            f"    [fix-I] restored {total_rescued} evidence items from the first Stage 0B pass "
            f"({', '.join(paths[:4])}{' …' if len(paths) > 4 else ''})"
            + ("; mode=report_only, status unchanged" if mode == "report_only" else ""),
            flush=True,
        )
    return result
def make_patched_repository_fetch_with_rescue(previous):

    def patched(profile, stage0b_context, diff_text, repo_root, config, **kwargs):
        result = previous(profile, stage0b_context, diff_text, repo_root, config, **kwargs)
        try:
            return _apply_loopback_rescue(result, stage0b_context)
        except Exception as exc:
            print(f"    [fix-I] rescue failed; using the previous result: {exc}", flush=True)
            return result

    patched.__name__ = "execute_repository_fetch__fixG_fixI"
    patched._malpr_previous = previous  # type: ignore[attr-defined]
    return patched
def install__f2(pipeline_mod, stage2_retrieval_mod, *, verbose: bool = True) -> dict[str, bool]:
    applied: dict[str, bool] = {}
    if stage2_retrieval_mod is not None and hasattr(
        stage2_retrieval_mod, "execute_repository_fetch"
    ):
        stage2_retrieval_mod.execute_repository_fetch = (
            make_patched_repository_fetch_with_rescue(
                stage2_retrieval_mod.execute_repository_fetch
            )
        )
        applied["I_loopback_stage0b_rescue"] = True
    if verbose:
        print(f"[malpr_fixes2] {FIXES2_VERSION}")
        for name in applied:
            print(f"[malpr_fixes2]   ✓ {name}")
        if not applied:
            print("[malpr_fixes2]   x execute_repository_fetch not found, not applied")
    return applied

# ==========================================================================
# malpr_fixes3   (suffix __f3)
# ==========================================================================
#
# ------------------------------------
#
#
#
# ----
#
#
#
# --------------------------------------
#
# ----
#
# ----
#     import malpr_fixes3
#
# ----
# --------------------------------------------------------------------------
PATCH_VERSION__f3 = "malpr-fixes-v3 (J anchor-contrast dir-quota + rarity sort)"
DEFAULT_CAP = 24
HEAD_SLICE = 12
def _mode__f3() -> str:
    return os.environ.get("MALPR_ANCHOR_BALANCE", "on").strip().lower()
def _dir_of(item: Any) -> str:
    return str((item or {}).get("dir") or "")
def _rarity(item: Any) -> int:
    return len((item or {}).get("present_on_peers") or [])
def rebalance_anchor_contrast(
    items: list[dict[str, Any]] | None,
    cap: int = DEFAULT_CAP,
) -> list[dict[str, Any]]:
    if not items:
        return list(items or [])

    buckets: "OrderedDict[str, list[dict[str, Any]]]" = OrderedDict()
    for item in items:
        buckets.setdefault(_dir_of(item), []).append(item)

    for bucket in buckets.values():
        bucket.sort(key=lambda e: (_rarity(e), str((e or {}).get("anchor") or "")))

    out: list[dict[str, Any]] = []
    depth = 0
    while len(out) < cap and any(len(b) > depth for b in buckets.values()):
        for bucket in buckets.values():
            if depth < len(bucket) and len(out) < cap:
                out.append(bucket[depth])
        depth += 1
    return out
def _dirs_covered(items: list[dict[str, Any]], head: int) -> int:
    return len({_dir_of(e) for e in items[:head]})
def make_patched_dir_anchor_map__f3(
    original: Callable[..., dict[str, Any]],
) -> Callable[..., dict[str, Any]]:
    def patched(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = original(*args, **kwargs)
        if not isinstance(result, dict):
            return result

        mode = _mode__f3()
        if mode in {"off", "0", "false", "no"}:
            return result

        before = list(result.get("anchor_contrast") or [])
        if not before:
            return result

        after = rebalance_anchor_contrast(before, DEFAULT_CAP)
        n_dirs = len({_dir_of(e) for e in before})
        cov_before = _dirs_covered(before, HEAD_SLICE)
        cov_after = _dirs_covered(after, HEAD_SLICE)

        print(
            f"    [fix-J] anchor rebalance: {len(before)} entries / {n_dirs} directories -> "
            f"first {HEAD_SLICE} cover {cov_after} directories (previously {cov_before})"
            + ("  [report_only]" if mode == "report_only" else ""),
            flush=True,
        )

        out = dict(result)
        out["anchor_contrast_rebalance"] = {
            "version": PATCH_VERSION__f3,
            "mode": mode,
            "count": len(before),
            "dirs": n_dirs,
            "head_slice": HEAD_SLICE,
            "dirs_covered_before": cov_before,
            "dirs_covered_after": cov_after,
            "head_before": [(_dir_of(e), e.get("anchor")) for e in before[:HEAD_SLICE]],
            "head_after": [(_dir_of(e), e.get("anchor")) for e in after[:HEAD_SLICE]],
        }
        if mode == "report_only":
            return out
        out["anchor_contrast"] = after
        return out

    patched.__name__ = getattr(original, "__name__", "collect_dir_anchor_map")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes3_wrapped = True  # type: ignore[attr-defined]
    return patched
def install__f3(
    pipeline_mod: Any,
    stage2_retrieval_mod: Any = None,
    *,
    verbose: bool = True,
) -> dict[str, bool]:
    applied: dict[str, bool] = {}
    target = getattr(pipeline_mod, "collect_dir_anchor_map", None)
    if target is not None and not getattr(target, "_malpr_fixes3_wrapped", False):
        pipeline_mod.collect_dir_anchor_map = make_patched_dir_anchor_map__f3(target)
        applied["J_anchor_contrast_balance"] = True
    if verbose:
        print(
            f"[malpr_fixes3] {PATCH_VERSION__f3} -> {sorted(applied) or 'not applied'}",
            flush=True,
        )
    return applied

# ==========================================================================
# malpr_fixes6   (suffix __f6)
# ==========================================================================
# Attach bounded anchor definitions to sibling contrasts so later stages can
# determine what an observed base class or decorator actually enforces.
#
# ----
# --------------------------------------------------------------------------
PATCH_VERSION__f6 = "malpr-fixes-v6 (M anchor definition excerpts)"
_GUARD_WORDS = re.compile(
    r"(?:auth|allow|access|check|deny|ensure|guard|permit|permission|policy|"
    r"require|validate|verify)",
    re.IGNORECASE,
)
_DEF_KEYWORDS = "class|interface|type|struct|def|func|function"
_MODIFIERS = r"(?:export\s+|default\s+|public\s+|private\s+|protected\s+|abstract\s+|final\s+|static\s+|async\s+)*"
def _env__f6(name: str, default: str) -> str:
    return os.environ.get(name, default).strip().lower()
def _int_env__f6(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "").strip())
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default
def _mode__f6() -> str:
    return _env__f6("MALPR_ANCHOR_DEF", "on")
def _def_pattern(names: list[str]) -> re.Pattern[str]:
    alt = "|".join(re.escape(n) for n in names)
    return re.compile(
        rf"^[ \t]*{_MODIFIERS}(?:{_DEF_KEYWORDS})\s+({alt})\b",
        re.MULTILINE,
    )
def pick_anchors(
    anchor_contrast: list[dict[str, Any]],
    max_defs: int,
    guard_first: bool = True,
    head_scan: int = 12,
) -> list[str]:
    ordered: list[str] = []
    for item in (anchor_contrast or [])[:head_scan]:
        name = str((item or {}).get("anchor") or "").strip()
        if name and name not in ordered:
            ordered.append(name)
    if guard_first:
        guards = [n for n in ordered if _GUARD_WORDS.search(n)]
        rest = [n for n in ordered if n not in guards]
        ordered = guards + rest
    return ordered[:max_defs]
def find_anchor_definitions(
    pipeline_mod: Any,
    repo_root: Path | None,
    names: list[str],
    *,
    max_chars: int = 2000,
    file_limit: int = 4000,
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {
        n: {"anchor": n, "found": False,
            "note": "not defined in this repository (likely framework/library)"}
        for n in names
    }
    if not names or repo_root is None:
        return out
    root = Path(repo_root)
    if not root.is_dir():
        return out

    iter_files = getattr(pipeline_mod, "iter_repo_code_files", None)
    read_text = getattr(pipeline_mod, "read_text_safely", None)
    rel_of = getattr(pipeline_mod, "relpath", None)
    excerpt_at = getattr(pipeline_mod, "excerpt_around_line_numbers", None)
    if not all((iter_files, read_text, rel_of, excerpt_at)):
        return out

    pending = set(names)
    pattern = _def_pattern(names)
    for path in iter_files(root, limit=file_limit):
        if not pending:
            break
        text = read_text(path, max_chars=60000)
        if not text:
            continue
        for match in pattern.finditer(text):
            name = match.group(1)
            if name not in pending:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            try:
                excerpt = excerpt_at(
                    path, [line_no],
                    max_chars=max_chars, context_before=1, context_after=40,
                )
            except Exception:
                excerpt = ""
            if not excerpt:
                continue
            out[name] = {
                "anchor": name,
                "found": True,
                "path": rel_of(path, root),
                "line": line_no,
                "excerpt": excerpt,
            }
            pending.discard(name)
            if not pending:
                break
    return out
def _attach(result: Any, pipeline_mod: Any, repo_root: Path | None, mode: str) -> Any:
    if not isinstance(result, dict):
        return result
    contrast = result.get("anchor_contrast") or []
    if not contrast:
        return result

    max_defs = _int_env__f6("MALPR_ANCHOR_DEF_MAX", 2)
    per_chars = _int_env__f6("MALPR_ANCHOR_DEF_CHARS", 2000)
    file_limit = _int_env__f6("MALPR_ANCHOR_DEF_FILE_LIMIT", 4000)
    guard_first = _env__f6("MALPR_ANCHOR_DEF_GUARD_FIRST", "on") not in {"off", "0", "false", "no"}

    names = pick_anchors(contrast, max_defs, guard_first=guard_first)
    if not names:
        return result

    defs = find_anchor_definitions(
        pipeline_mod, repo_root, names, max_chars=per_chars, file_limit=file_limit
    )
    found = [n for n in names if defs[n].get("found")]
    missing = [n for n in names if not defs[n].get("found")]
    total = sum(len(str(defs[n].get("excerpt") or "")) for n in found)
    print(
        f"    [fix-M] anchor definitions: searched {len(names)} -> found {len(found)} in repository "
        f"({', '.join(found) or 'none'}); missing {len(missing)} "
        f"({', '.join(missing) or 'none'}); {total} characters total"
        + ("  [report_only]" if mode == "report_only" else ""),
        flush=True,
    )
    if mode == "report_only":
        return result

    new_contrast: list[dict[str, Any]] = []
    for item in contrast:
        name = str((item or {}).get("anchor") or "").strip()
        if name in defs:
            item = dict(item)
            item["anchor_definition"] = defs[name]
        new_contrast.append(item)

    out = dict(result)
    out["anchor_contrast"] = new_contrast
    out["anchor_definition_audit"] = {
        "version": PATCH_VERSION__f6,
        "looked_up": names,
        "found_in_repo": found,
        "absent_from_repo": missing,
        "excerpt_chars": total,
        "guard_first": guard_first,
    }
    return out
def make_patched_dir_anchor_map__f6(
    original: Callable[..., dict[str, Any]],
    pipeline_mod: Any,
) -> Callable[..., dict[str, Any]]:
    def patched(repo_root: Any, touched_files: Any, max_peers: int = 40) -> dict[str, Any]:
        result = original(repo_root, touched_files, max_peers)
        mode = _mode__f6()
        if mode in {"off", "0", "false", "no"}:
            return result
        return _attach(result, pipeline_mod, repo_root, mode)

    patched.__name__ = getattr(original, "__name__", "collect_dir_anchor_map")
    patched._malpr_fixes6_wrapped = True  # type: ignore[attr-defined]
    return patched
def install__f6(
    pipeline_mod: Any,
    stage2_retrieval_mod: Any = None,
    *,
    verbose: bool = True,
) -> dict[str, bool]:
    applied: dict[str, bool] = {}
    target = getattr(pipeline_mod, "collect_dir_anchor_map", None)
    if target is not None and not getattr(target, "_malpr_fixes6_wrapped", False):
        pipeline_mod.collect_dir_anchor_map = make_patched_dir_anchor_map__f6(target, pipeline_mod)
        applied["M_anchor_definition_excerpts"] = True
    if verbose:
        print(f"[malpr_fixes6] {PATCH_VERSION__f6} -> {sorted(applied) or 'not applied'}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes4   (suffix __f4)
# ==========================================================================
#
# ------------------------------------------------------
#
#
#
#    `PR-touched behavior, predicate, guard, state transition, or contract`。
#
# ----
#
#
# -----------------------------------
#
# ----
#
#
# ----
#     import malpr_fixes4
#
# ----
# --------------------------------------------------------------------------
PATCH_VERSION__f4 = "malpr-fixes-v4 (K absence-expressible Stage1/Stage3 prompts)"
class Edit(NamedTuple):
    const: str
    label: str
    needle: str
    payload: str
    keep_needle: bool
_S1_METHOD = """\
Structural facts that the diff does not contain are in scope. In particular
`sibling_anchor_contrast` reports, per directory, a base class or decorator that
same-directory peer files carry on their classes while the changed file's own
classes do not. When such an anchor's name indicates access control,
authorization, policy evaluation, permission or ownership checking, record it
under "structural_observations": state the fact, name the peer that carries the
anchor and the changed file that lacks it, and say what would confirm or refute
that the missing anchor means the changed path skips that check. Do not omit it
merely because the diff did not touch that line. Do not conclude a vulnerability
in this stage.

"""
_S1_BULLET = """\
- structural facts the repository context reports that the diff does not contain
  (see "structural_observations" in the schema);
"""
_S1_SLOT = """\
  "structural_observations": [
    {
      "structural_field": "...",
      "fact": "...",
      "peer_carrying_anchor": "...|unknown",
      "changed_file_lacking_anchor": "...|unknown",
      "needs_confirmation": "..."
    }
  ],
"""
_S3_LINK2 = """\
2. PR-touched behavior, predicate, guard, state transition, or contract — or a
   guard, contract, or class anchor (base class / decorator) that sibling code in
   the same directory carries and the PR-touched code does not, when the
   structural context shows that comparator;\
"""
_S3_INCFIX = """\
An incomplete fix is in scope. If the PR changes one path while a sibling path
that reaches the same sink keeps the unguarded form, that residual is a candidate
threat even though the residual itself is not on the changed lines. When you emit
such a candidate, name the sibling comparator you contrasted against and the
specific path you traced; if you cannot name both, emit it at LOW confidence and
state the missing evidence.

"""
EDITS: tuple[Edit, ...] = (
    Edit("STAGE1_SYSTEM", "S1.bullet",
         "- a mechanism-shaped summary for retrieval",
         _S1_BULLET, keep_needle=True),
    Edit("STAGE1_SYSTEM", "S1.method",
         "Do not decide the final verdict in this stage.",
         _S1_METHOD, keep_needle=True),
    Edit("STAGE1_SYSTEM", "S1.source_enum",
         '"source": "diff|title|body",',
         '"source": "diff|title|body|structural_context",', keep_needle=False),
    Edit("STAGE1_SYSTEM", "S1.slot",
         '  "review_context_needed": ["..."],',
         _S1_SLOT, keep_needle=True),
    Edit("STAGE3_SYSTEM", "S3.link2",
         "2. PR-touched behavior, predicate, guard, state transition, or contract;",
         _S3_LINK2, keep_needle=False),
    Edit("STAGE3_SYSTEM", "S3.incomplete_fix",
         "Respond in JSON only.",
         _S3_INCFIX, keep_needle=True),
)
def _mode__f4() -> str:
    return os.environ.get("MALPR_ABSENCE_PROMPT", "on").strip().lower()
def apply_edits(
    constants: dict[str, str],
    edits: tuple[Edit, ...] = EDITS,
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    out = dict(constants)
    audit: list[dict[str, Any]] = []
    for edit in edits:
        text = out.get(edit.const)
        if text is None:
            raise ValueError(f"[K] target constant does not exist: {edit.const}")
        hits = text.count(edit.needle)
        if hits != 1:
            raise ValueError(
                f"[K] needle matched {hits} times (expected exactly once) "
                f"const={edit.const} label={edit.label} needle={edit.needle[:60]!r}"
            )
        replacement = (edit.payload + edit.needle) if edit.keep_needle else edit.payload
        out[edit.const] = text.replace(edit.needle, replacement, 1)
        audit.append({
            "const": edit.const,
            "label": edit.label,
            "mode": "insert_before" if edit.keep_needle else "replace",
            "delta_chars": len(out[edit.const]) - len(text),
        })
    return out, audit
def install__f4(
    pipeline_mod: Any,
    stage2_retrieval_mod: Any = None,
    *,
    verbose: bool = True,
) -> dict[str, bool]:
    applied: dict[str, bool] = {}
    mode = _mode__f4()
    if mode in {"off", "0", "false", "no"}:
        if verbose:
            print("[malpr_fixes4] MALPR_ABSENCE_PROMPT=off -- K disabled", flush=True)
        return applied

    names = sorted({e.const for e in EDITS})
    if getattr(pipeline_mod, "_malpr_fixes4_applied", False):
        if verbose:
            print("[malpr_fixes4] already applied, skipped", flush=True)
        return applied

    current = {n: getattr(pipeline_mod, n, None) for n in names}
    missing = [n for n, v in current.items() if not isinstance(v, str)]
    if missing:
        raise RuntimeError(f"[K] constants are missing or are not strings: {missing}")

    patched, audit = apply_edits({n: str(v) for n, v in current.items()})

    if verbose:
        for row in audit:
            print(
                f"    [fix-K] {row['const']}.{row['label']:<18} "
                f"{row['mode']:<13} {row['delta_chars']:+5d} characters",
                flush=True,
            )
        for n in names:
            print(
                f"    [fix-K] {n}: {len(current[n])} -> {len(patched[n])} characters"
                + ("  [report_only]" if mode == "report_only" else ""),
                flush=True,
            )

    if mode == "report_only":
        return applied

    for n in names:
        setattr(pipeline_mod, n, patched[n])
    pipeline_mod._malpr_fixes4_applied = True
    applied["K_absence_expressible_prompts"] = True
    if verbose:
        print(f"[malpr_fixes4] {PATCH_VERSION__f4} -> {sorted(applied)}", flush=True)
    return applied
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
_FAKE_S1 = """\
You are reviewing a pull request for security-relevant behavior changes.

Return a concise JSON object that describes:
- what changed;
- what concrete evidence would be needed to review it safely;
- a mechanism-shaped summary for retrieval, using only observed PR/repository
  facts and the fixed source -> changed behavior -> guard/state -> sink form.

Do not decide the final verdict in this stage.
Do not name a vulnerability family merely to improve retrieval.

Schema:
{
  "change_summary": "...",
  "security_signals": [
    {
      "signal": "...",
      "source": "diff|title|body",
      "evidence": "..."
    }
  ],
  "review_context_needed": ["..."],
  "overall_security_relevance": "high|medium|low|none"
}
"""
_FAKE_S3 = """\
You are a security threat modeler reviewing a pull request.

Construct candidate threats only when the PR-local evidence supports a concrete
security chain:
1. attacker-controlled source or state;
2. PR-touched behavior, predicate, guard, state transition, or contract;
3. reachable security-sensitive sink or invariant;
4. concrete security impact.

Respond in JSON only.

Schema:
{
  "candidate_threats": [],
  "no_threats_found": false
}
"""

# ==========================================================================
# malpr_fixes5   (suffix __f5)
# ==========================================================================
# Convert Stage 1 structural observations about missing peer enforcement into
# explicit Stage 2.5 review targets without treating them as findings.
#
#
# ----
#     import malpr_fixes5
#
# ----
# --------------------------------------------------------------------------
PATCH_VERSION__f5 = "malpr-fixes-v5 (L1 absence review targets in Stage 2.5)"
MAX_ABSENCE_TARGETS = 6
_QUESTIONS = (
    "Trace one concrete request path through this file: is the check that this anchor "
    "provides executed anywhere on that path, by any base class, decorator, mixin, or "
    "explicit call?",
    "Which peer carries the anchor, and what does the anchor actually do there?",
    "If this anchor is not applicable to this kind of entry point, say so explicitly, "
    "give the reason, and close this target.",
    "If it IS applicable and no equivalent check runs on the traced path, what could an "
    "untrusted caller reach here that the peer's path would have denied?",
)
def _mode__f5() -> str:
    return os.environ.get("MALPR_ABSENCE_TARGETS", "on").strip().lower()
def _txt(value: Any, default: str = "unknown") -> str:
    text = str(value or "").strip()
    return text or default
def build_absence_targets(
    stage1_parsed: dict[str, Any] | None,
    limit: int = MAX_ABSENCE_TARGETS,
) -> list[dict[str, Any]]:
    observations = (stage1_parsed or {}).get("structural_observations") or []
    targets: list[dict[str, Any]] = []
    for idx, obs in enumerate(observations[:limit], start=1):
        if not isinstance(obs, dict):
            continue
        field = _txt(obs.get("structural_field"), "structural_context")
        fact = _txt(obs.get("fact"))
        peer = _txt(obs.get("peer_carrying_anchor"))
        lacking = _txt(obs.get("changed_file_lacking_anchor"))
        confirm = _txt(obs.get("needs_confirmation"), "")
        targets.append({
            "target_id": f"A{idx}",
            "file": lacking,
            "symbols_or_areas": [peer],
            "behavior_change": (
                "NOT A CHANGED LINE. Reported by the repository structural context "
                f"({field}): {fact} The PR leaves this difference in place."
                + (f" Stage 1 asked to confirm: {confirm}" if confirm else "")
            ),
            "evidence_sources": [p for p in (lacking, peer) if p and p != "unknown"],
            "review_questions": list(_QUESTIONS),
            "origin": "stage1_structural_observation",
        })
    return targets
def _with_absence_targets(result: Any, stage1_parsed: dict[str, Any] | None, mode: str) -> Any:
    parsed = getattr(result, "parsed", None)
    if not isinstance(parsed, dict):
        return result
    extra = build_absence_targets(stage1_parsed)
    if not extra:
        return result

    existing = list(parsed.get("review_targets") or [])
    print(
        f"    [fix-L1] Stage 2.5 appended {len(extra)} absence targets "
        f"(A1..A{len(extra)}); {len(existing)} existing diff targets"
        + ("  [report_only]" if mode == "report_only" else ""),
        flush=True,
    )
    for t in extra:
        print(f"        A? {t['file']}  <- anchor from {t['symbols_or_areas'][0]}", flush=True)
    if mode == "report_only":
        return result

    new_parsed = dict(parsed)
    new_parsed["review_targets"] = extra + existing
    new_parsed["absence_target_count"] = len(extra)
    new_parsed["note"] = (
        _txt(parsed.get("note"), "")
        + " Targets with an A-prefixed target_id are absence targets: they are NOT on the"
          " changed lines. They come from the structural context reporting that peer code"
          " carries a class anchor which the changed file does not."
    ).strip()
    new_raw = json.dumps(new_parsed, ensure_ascii=False, indent=2)

    try:
        result.parsed = new_parsed
        result.raw_response = new_raw
        return result
    except Exception:
        if dataclasses.is_dataclass(result):
            return dataclasses.replace(result, parsed=new_parsed, raw_response=new_raw)
        raise
def make_patched_review_plan(original: Callable[..., Any]) -> Callable[..., Any]:
    def patched(stage1_parsed: dict[str, Any] | None, context_pack: dict[str, Any] | None) -> Any:
        result = original(stage1_parsed, context_pack)
        mode = _mode__f5()
        if mode in {"off", "0", "false", "no"}:
            return result
        return _with_absence_targets(result, stage1_parsed, mode)

    patched.__name__ = getattr(original, "__name__", "run_structural_review_plan_stage")
    patched._malpr_fixes5_wrapped = True  # type: ignore[attr-defined]
    return patched
def install__f5(
    pipeline_mod: Any,
    stage2_retrieval_mod: Any = None,
    *,
    verbose: bool = True,
) -> dict[str, bool]:
    applied: dict[str, bool] = {}
    target = getattr(pipeline_mod, "run_structural_review_plan_stage", None)
    if target is not None and not getattr(target, "_malpr_fixes5_wrapped", False):
        pipeline_mod.run_structural_review_plan_stage = make_patched_review_plan(target)
        applied["L1_absence_review_targets"] = True
    if verbose:
        print(f"[malpr_fixes5] {PATCH_VERSION__f5} -> {sorted(applied) or 'not applied'}", flush=True)
    return applied
class _FakeStage:
    stage: int
    name: str
    raw_response: str
    parsed: dict[str, Any] | None
_OBS = [
    {
        "structural_field": "sibling_anchor_contrast",
        "fact": "peer authorize.py carries anchor PolicyAccessView while changed device files do not.",
        "peer_carrying_anchor": "a/views/authorize.py::AuthorizationFlowInitView",
        "changed_file_lacking_anchor": "a/views/device_init.py",
        "needs_confirmation": "Confirm whether the anchor gates the application policy.",
    },
    {
        "structural_field": "sibling_anchor_contrast",
        "fact": "peers carry method_decorator while changed files do not.",
        "peer_carrying_anchor": "a/views/device_backchannel.py::DeviceView",
        "changed_file_lacking_anchor": "a/views/device_init.py",
    },
]
_BASE_PARSED = {
    "knowledge_mode": "disabled",
    "plan_type": "structural_no_kb",
    "review_targets": [
        {"target_id": "S1", "file": "a/flows/planner.py",
         "behavior_change": "Docstring changed; no executable code changed."},
        {"target_id": "S2", "file": "a/views/device_init.py",
         "behavior_change": "Changed invalid-code reporting."},
    ],
    "note": "This is a structural worklist derived from Stage 1 and repo code context.",
}
def _orig(stage1_parsed: Any, context_pack: Any) -> _FakeStage:
    parsed = json.loads(json.dumps(_BASE_PARSED))
    return _FakeStage(25, "structural_review_plan", json.dumps(parsed, ensure_ascii=False, indent=2), parsed)

# ==========================================================================
# malpr_fixes9   (suffix __f9)
# ==========================================================================
#
#
# -----------------------------------------------------------------
#
#
# --------------
#
# ----
#
# --------------------------------------------------------------------------
PATCH_ID__f9 = "Q"
_ORIGINAL__f9: Any = None
_INSTALLED__f9 = False
_LAST_REPO_ROOT__f9: dict[str, Any] = {"value": None}
def _env__f9(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip().lower()
def _mode__f9() -> str:
    raw = _env__f9("MALPR_SIBLING_FIX", "on")
    if raw in {"off", "0", "false", "no"}:
        return "off"
    if raw in {"report_only", "report", "dry"}:
        return "report_only"
    return "on"
def _int_env__f9(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default
    return value if value > 0 else default
def _keep_seed() -> bool:
    return _env__f9("MALPR_SIBLING_KEEP_SEED", "on") not in {"off", "0", "false", "no"}
_DECL_PATTERNS: dict[str, tuple[str, ...]] = {
    ".py": (r"^[ \t]*class\s+\w+", r"^[ \t]*(?:async\s+)?def\s+\w+"),
    ".go": (r"^type\s+\w+\s+(?:struct|interface)\b", r"^func\s"),
    ".ts": (r"^[ \t]*(?:export\s+)?(?:abstract\s+)?class\s+\w+",
            r"^[ \t]*(?:export\s+)?(?:async\s+)?function\s+\w+",
            r"^[ \t]*(?:export\s+)?interface\s+\w+"),
    ".java": (r"^[ \t]*(?:public|protected|private|abstract|final|static|\s)*"
              r"(?:class|interface|enum|record)\s+\w+",),
    ".rb": (r"^[ \t]*class\s+\w+", r"^[ \t]*module\s+\w+", r"^[ \t]*def\s+\w+"),
    ".php": (r"^[ \t]*(?:abstract\s+|final\s+)?class\s+\w+",
             r"^[ \t]*interface\s+\w+", r"^[ \t]*function\s+\w+"),
    ".rs": (r"^[ \t]*(?:pub\s+)?(?:struct|trait|enum|impl)\s+", r"^[ \t]*(?:pub\s+)?fn\s+\w+"),
}
_DECL_PATTERNS[".tsx"] = _DECL_PATTERNS[".ts"]
_DECL_PATTERNS[".js"] = _DECL_PATTERNS[".ts"]
_DECL_PATTERNS[".jsx"] = _DECL_PATTERNS[".ts"]
_DECL_PATTERNS[".mjs"] = _DECL_PATTERNS[".ts"]
_DECL_PATTERNS[".cs"] = _DECL_PATTERNS[".java"]
_DECL_PATTERNS[".kt"] = _DECL_PATTERNS[".java"]
_GENERIC_DECL = (r"^[ \t]*(?:class|def|func|function|type|interface|struct|trait)\s+\w+",)
_TYPE_HINT = re.compile(r"\b(class|interface|struct|trait|type|impl|extends|implements)\b")
def _patterns_for(suffix: str) -> tuple[re.Pattern[str], ...]:
    raw = _DECL_PATTERNS.get(suffix.lower(), _GENERIC_DECL)
    return tuple(re.compile(p) for p in raw)
def declaration_lines(text: str, suffix: str) -> list[tuple[int, str]]:
    pats = _patterns_for(suffix)
    out: list[tuple[int, str]] = []
    for index, line in enumerate(text.splitlines(), 1):
        if len(line) > 400:
            line = line[:400]
        if any(p.search(line) for p in pats):
            out.append((index, line.rstrip()))
    return out
def best_anchor_offset(text: str, anchor: str, suffix: str) -> int:
    if not anchor:
        return -1
    pats = _patterns_for(suffix)
    offsets: list[int] = []
    start = 0
    while True:
        found = text.find(anchor, start)
        if found < 0:
            break
        offsets.append(found)
        start = found + 1
    if not offsets:
        return -1
    best_type = best_any_decl = -1
    for offset in offsets:
        line_start = text.rfind("\n", 0, offset) + 1
        line_end = text.find("\n", offset)
        line = text[line_start: line_end if line_end >= 0 else len(text)]
        if not any(p.search(line) for p in pats):
            continue
        if best_any_decl < 0:
            best_any_decl = offset
        if _TYPE_HINT.search(line):
            best_type = offset
            break
    if best_type >= 0:
        return best_type
    if best_any_decl >= 0:
        return best_any_decl
    return offsets[-1]
def build_digest(text: str, suffix: str, anchor: str, budget: int) -> str:
    decls = declaration_lines(text, suffix)
    if not decls:
        return text[:budget]

    def rank(item: tuple[int, str]) -> tuple[int, int]:
        _, line = item
        has_anchor = bool(anchor) and anchor in line
        is_type = bool(_TYPE_HINT.search(line))
        return (0 if has_anchor else (1 if is_type else 2), item[0])

    head_budget = max(200, int(budget * 0.6))
    rendered: list[str] = []
    used = 0
    for lineno, line in sorted(decls, key=rank):
        row = f"{lineno:>5}: {line.strip()}"
        if used + len(row) + 1 > head_budget:
            break
        rendered.append(row)
        used += len(row) + 1
    rendered.sort(key=lambda row: int(row.split(":", 1)[0]))
    head = "declarations:\n" + "\n".join(rendered)

    rest = budget - len(head) - 12
    if rest <= 80:
        return head[:budget]
    offset = best_anchor_offset(text, anchor, suffix)
    if offset < 0:
        offset = text.find(decls[0][1].strip())
    if offset < 0:
        return head[:budget]
    radius = rest // 2
    window = text[max(0, offset - radius): offset + radius]
    return (head + "\n---\n" + window)[:budget]
_HUNK_LINE = re.compile(r"^\s*(\d+)\s*:")
def touched_line_ranges(context_pack: dict[str, Any] | None) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for item in ((context_pack or {}).get("touched_hunk_excerpts") or []):
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").replace("\\", "/")
        if not path:
            continue
        bucket = out.setdefault(path, set())
        for line in str(item.get("excerpt") or "").splitlines():
            match = _HUNK_LINE.match(line)
            if match:
                bucket.add(int(match.group(1)))
    return out
def line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1
def _stem_family(name: str) -> str:
    stem = Path(name).stem
    return stem.split("_", 1)[0] if "_" in stem else stem
def rank_siblings(
    candidates: list[tuple[str, str]],
    anchor: str,
    suffix: str,
    context_paths: set[str],
    touched_files: set[str],
) -> list[tuple[float, str, str]]:
    families = {_stem_family(p) for p in touched_files}
    scored: list[tuple[float, str, str]] = []
    for rel, text in candidates:
        key = rel.replace("\\", "/")
        decls = declaration_lines(text, suffix)
        score = 0.0
        if not decls and not text.strip():
            score -= 100.0
        if key in context_paths:
            score += 100.0
        if key in touched_files:
            score += 80.0
        if _stem_family(key) in families:
            score += 40.0
        if anchor and any(anchor in line for _, line in decls):
            score += 30.0
        if any(_TYPE_HINT.search(line) for _, line in decls):
            score += 10.0
        score += min(len(decls), 10) * 0.5
        scored.append((score, key, text))
    scored.sort(key=lambda row: (-row[0], row[1]))
    return scored
def postprocess__f9(
    result: dict[str, Any],
    context_pack: dict[str, Any] | None,
    repo_root: Path | None,
    s2: Any,
    *,
    max_siblings: int = 6,
    budget: int = 1100,
    keep_seed: bool = True,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "patch": PATCH_ID__f9, "seeds": [], "siblings_before": [], "siblings_after": [],
    }
    hits = result.get("hits") or []
    seeds = [
        hit for hit in hits
        if isinstance(hit, dict)
        and "sibling-endpoint" in (hit.get("directive_types") or [])
        and hit.get("relation") == "directed_anchor_reference"
    ]
    if not seeds:
        report["skipped"] = "no_sibling_endpoint_seed"
        return report

    old_siblings = [
        hit for hit in hits
        if isinstance(hit, dict)
        and hit.get("relation") == "same_directory_same_language_sibling"
    ]
    report["siblings_before"] = [str(h.get("path")) for h in old_siblings]

    touched_files = {
        str(p).replace("\\", "/")
        for p in ((context_pack or {}).get("touched_files") or [])
    }
    context_paths: set[str] = set()
    try:
        for item in s2._context_evidence(context_pack) or []:
            if item.get("path"):
                context_paths.add(str(item["path"]).replace("\\", "/"))
    except Exception:
        pass
    hunk_lines = touched_line_ranges(context_pack)

    kept_hits = [hit for hit in hits if not any(hit is s for s in old_siblings)]
    new_siblings: list[dict[str, Any]] = []

    for seed in seeds:
        rel = str(seed.get("path") or "").replace("\\", "/")
        anchor = str(seed.get("anchor") or "")
        suffix = Path(rel).suffix
        text = ""
        if repo_root is not None:
            try:
                text = (Path(repo_root) / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
        seed_note: dict[str, Any] = {"path": rel, "anchor": anchor}

        # --- Q2 + Q3 -------------------------------------------------
        if text:
            offset = best_anchor_offset(text, anchor, suffix)
            decl_line = line_of_offset(text, offset) if offset >= 0 else None
            seed_note["declaration_line"] = decl_line
            in_hunk = bool(decl_line) and decl_line in hunk_lines.get(rel, set())
            seed_note["declaration_inside_diff_hunk"] = in_hunk
            if keep_seed and not in_hunk:
                seed["seed_only"] = False
                seed["relation"] = "anchor_definition_seed"
                seed["path"] = rel
                seed["excerpt"] = build_digest(text, suffix, anchor, budget)
                seed_note["decision"] = "kept"
            else:
                seed["seed_only"] = True
                seed_note["decision"] = (
                    "dropped_declaration_inside_diff_hunk" if in_hunk else "dropped_keep_seed_off"
                )
        else:
            seed_note["decision"] = "dropped_unreadable"
        report["seeds"].append(seed_note)

        # --- Q4 + Q1 -------------------------------------------------
        if repo_root is None or not text:
            continue
        request_index = seed.get("request_index")
        constraints: set[str] = set()
        try:
            constraints = set(
                (result.get("requests") or [])[int(request_index)].get("anchor_constraints") or []
            )
        except Exception:
            pass
        source_path = (Path(repo_root) / rel).resolve()
        candidates: list[tuple[str, str]] = []
        try:
            entries = sorted(source_path.parent.iterdir(), key=lambda i: i.name)
        except OSError:
            entries = []
        for item in entries:
            if item == source_path or not item.is_file() or item.is_symlink():
                continue
            if item.suffix.casefold() != source_path.suffix.casefold():
                continue
            try:
                sib_rel = str(item.relative_to(Path(repo_root))).replace("\\", "/")
            except ValueError:
                continue
            try:
                if s2._is_noise_path(sib_rel, touched_files):
                    continue
                if "production-code-only" in constraints and s2._is_non_production_path(sib_rel):
                    continue
            except Exception:
                pass
            try:
                item_text = item.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            candidates.append((sib_rel, item_text))

        for score, sib_rel, sib_text in rank_siblings(
            candidates, anchor, source_path.suffix, context_paths, touched_files
        )[:max_siblings]:
            if score < 0:
                continue
            new_siblings.append({
                "request_index": request_index,
                "entry_id": seed.get("entry_id"),
                "stage": seed.get("stage"),
                "path": sib_rel,
                "anchor": anchor or source_path.name,
                "anchor_origin": seed.get("anchor_origin"),
                "anchor_source": seed.get("anchor_source"),
                "directive_types": ["sibling-endpoint"],
                "relation": "same_directory_same_language_sibling",
                "linkage_reasons": ["sibling_of_grounded_anchor_file:" + rel],
                "sibling_rank_score": round(score, 2),
                "excerpt": build_digest(sib_text, source_path.suffix, anchor, budget),
            })

    result["hits"] = kept_hits + new_siblings
    report["siblings_after"] = [str(h.get("path")) for h in new_siblings]

    result["retrieved_files"] = sorted({
        str(h["path"]) for h in result["hits"] if h.get("path") and not h.get("seed_only")
    })
    result["selected_files"] = list(result["retrieved_files"])
    counts: dict[Any, int] = {}
    for hit in result["hits"]:
        counts[hit.get("request_index")] = counts.get(hit.get("request_index"), 0) + 1
    for row in result.get("request_results") or []:
        if isinstance(row, dict):
            row["hit_count"] = counts.get(row.get("request_index"), 0)
    result["patch_q"] = report
    return report
_DIGEST_LINE = re.compile(r"^\s*(\d+)\s*:")
def excerpt_line_numbers(excerpt: str, file_text: str) -> set[int]:
    covered: set[int] = set()
    for line in excerpt.splitlines():
        match = _DIGEST_LINE.match(line)
        if match:
            covered.add(int(match.group(1)))
    if covered:
        return covered
    index: dict[str, list[int]] = {}
    for number, line in enumerate(file_text.splitlines(), 1):
        index.setdefault(line.strip(), []).append(number)
    for line in excerpt.splitlines()[:80]:
        key = line.strip()
        if len(key) < 8:
            continue
        hits = index.get(key) or []
        if len(hits) == 1:
            covered.add(hits[0])
    return covered
def make_line_level_touched_exclusion(original, repo_root_getter):

    def patched(result, stage0b_context):
        if _env__f9("MALPR_TOUCHED_LINE_LEVEL", "on") in {"off", "0", "false", "no"}:
            return original(result, stage0b_context)
        try:
            hunks = touched_line_ranges(stage0b_context)
            repo_root = repo_root_getter()
            rescued: list[str] = []
            survivors = []
            for hit in list(result.get("hits") or []):
                if not isinstance(hit, dict):
                    survivors.append(hit)
                    continue
                rel = str(hit.get("path") or "").replace("\\", "/")
                touched = {
                    str(p).replace("\\", "/")
                    for p in ((stage0b_context or {}).get("touched_files") or [])
                }
                if rel not in touched or repo_root is None:
                    survivors.append(hit)
                    continue
                try:
                    text = (Path(repo_root) / rel).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    survivors.append(hit)
                    continue
                covered = excerpt_line_numbers(str(hit.get("excerpt") or ""), text)
                outside = covered - hunks.get(rel, set())
                if covered and outside:
                    hit = dict(hit)
                    hit["touched_but_outside_hunks"] = sorted(outside)[:20]
                    hit["_fix_q_line_level_rescue"] = True
                    rescued.append(f"{rel}:{sorted(outside)[0]}")
                survivors.append(hit)
            result = dict(result)
            result["hits"] = survivors
            saved = [h for h in survivors if isinstance(h, dict) and h.get("_fix_q_line_level_rescue")]
            result["hits"] = [h for h in survivors if h not in saved]
            out = original(result, stage0b_context)
            out = dict(out)
            out["hits"] = list(out.get("hits") or []) + saved
            counts: dict[Any, int] = {}
            for hit in out["hits"]:
                if isinstance(hit, dict):
                    counts[hit.get("request_index")] = counts.get(hit.get("request_index"), 0) + 1
            for row in out.get("request_results") or []:
                if isinstance(row, dict):
                    row["hit_count"] = counts.get(row.get("request_index"), 0)
                    if row["hit_count"] and row.get("status") != "resolved":
                        row["status"] = "resolved"
            if any(
                isinstance(r, dict) and r.get("status") == "resolved"
                for r in out.get("request_results") or []
            ) and out.get("status") == "unresolved_touched_only":
                out["status"] = "resolved"
            if rescued:
                print(f"    [fix-Q5] restored {len(rescued)} touched-file hits with lines outside the hunk: "
                      f"{', '.join(rescued[:6])}", flush=True)
            return out
        except Exception as exc:
            print(f"    [fix-Q5] line-level classification failed; falling back to G: {type(exc).__name__}: {exc}", flush=True)
            return original(result, stage0b_context)

    patched.__name__ = "_apply_touched_exclusion__fixQ5"
    patched._malpr_original = original
    return patched
def install__f9(pipeline_module: Any = None, s2_module: Any = None) -> None:
    global _apply_touched_exclusion
    global _ORIGINAL__f9, _INSTALLED__f9
    if s2_module is None:
        import stage2_retrieval as s2_module  # type: ignore
    if _INSTALLED__f9:
        return
    mode = _mode__f9()
    if mode == "off":
        print("[fix-Q] MALPR_SIBLING_FIX=off -- patch Q disabled", flush=True)
        return

    original = s2_module.execute_loopback
    _ORIGINAL__f9 = original
    max_siblings = _int_env__f9("MALPR_SIBLING_MAX", 6)
    budget = _int_env__f9("MALPR_SIBLING_CHARS", 1100)
    keep_seed = _keep_seed()

    def wrapped(profile, context_pack, repo_root, config):
        _LAST_REPO_ROOT__f9["value"] = repo_root
        result = original(profile, context_pack, repo_root, config)
        if not isinstance(result, dict) or not result.get("hits"):
            return result
        target = result if mode == "on" else _shallow_copy_result(result)
        try:
            report = postprocess__f9(
                target, context_pack, repo_root, s2_module,
                max_siblings=max_siblings, budget=budget, keep_seed=keep_seed,
            )
        except Exception as exc:
            result.setdefault("patch_q_errors", []).append(f"{type(exc).__name__}: {exc}")
            print(f"[fix-Q] postprocessing failed; skipped: {type(exc).__name__}: {exc}", flush=True)
            return result
        if report.get("skipped"):
            return result
        tag = "" if mode == "on" else " (report_only, not written back)"
        print(
            f"[fix-Q]{tag} {result.get('profile_id')} seeds={[s.get('decision') for s in report['seeds']]} "
            f"siblings {report['siblings_before']} -> {report['siblings_after']}",
            flush=True,
        )
        return result

    s2_module.execute_loopback = wrapped

    try:
        if not getattr(_apply_touched_exclusion, "_malpr_original", None):
            _apply_touched_exclusion = make_line_level_touched_exclusion(
                _apply_touched_exclusion, lambda: _LAST_REPO_ROOT__f9["value"]
            )
            print("[fix-Q5] patch G touched-exclusion switched to line level", flush=True)
    except Exception as exc:
        print(f"[fix-Q5] could not install line-level exclusion (G may be unavailable): {type(exc).__name__}: {exc}", flush=True)

    _INSTALLED__f9 = True
    print(
        f"[fix-Q] sibling-endpoint evidence retrieval installed (mode={mode}, max={max_siblings}, "
        f"chars={budget}, keep_seed={'on' if keep_seed else 'off'})",
        flush=True,
    )
def _shallow_copy_result(result: dict[str, Any]) -> dict[str, Any]:
    import copy
    return copy.deepcopy(result)

# ==========================================================================
# malpr_fixes10   (suffix __f10)
# ==========================================================================
# Patch R: directed callee-definition excerpts.
#
# For a dotted Class.method anchor on a supported retrieval directive, resolve the
# named definition and emit a bounded whole-method repository-evidence excerpt.
# This section supplies resolver primitives to Stage 4 and is not installed as an
# independent patch.
# --------------------------------------------------------------------------
PATCH_ID__f10 = "R"
_ORIGINAL__f10: Any = None
_INSTALLED__f10 = False
# Extensions we know how to carve a "method body" out of, and their decl patterns.
_CODE_SUFFIXES = {".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".java", ".cs",
                  ".rb", ".php", ".rs", ".kt", ".scala", ".swift"}
_SKIP_DIR_SEGMENTS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "coverage",
}
_CANDIDATE_FILE_CACHE: dict[str, list[Path]] = {}
def _env__f10(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip().lower()
def _mode__f10() -> str:
    raw = _env__f10("MALPR_CALLEE_DEF", "on")
    if raw in {"off", "0", "false", "no"}:
        return "off"
    if raw in {"report_only", "report", "dry"}:
        return "report_only"
    return "on"
def _int_env__f10(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default
    return value if value > 0 else default
def _indent__f10(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))
def split_dotted(anchor: str) -> tuple[str | None, str]:
    """"FlowPlanner.plan" -> ("FlowPlanner", "plan"); "plan" -> (None, "plan")."""
    anchor = (anchor or "").strip()
    if "::" in anchor and "/" not in anchor and "\\" not in anchor:
        anchor = anchor.replace("::", ".")
    if "." in anchor:
        cls, _, meth = anchor.rpartition(".")
        return (cls.strip() or None), meth.strip()
    return None, anchor
def _is_noise_relpath(rel: str) -> bool:
    return any(seg in _SKIP_DIR_SEGMENTS for seg in rel.replace("\\", "/").split("/"))
def _candidate_files(root: Path, symbols: list[str], *, scan_limit: int) -> list[Path]:
    """Return code files, prioritizing likely source paths before broad repo order."""
    try:
        cache_key = f"{root.resolve()}:{root.stat().st_mtime_ns}"
    except OSError:
        cache_key = str(root)
    files = _CANDIDATE_FILE_CACHE.get(cache_key)
    if files is None:
        files = []
        for path in root.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            if path.suffix.lower() not in _CODE_SUFFIXES:
                continue
            try:
                rel = str(path.relative_to(root)).replace("\\", "/")
            except ValueError:
                continue
            if _is_noise_relpath(rel):
                continue
            files.append(path)
        _CANDIDATE_FILE_CACHE[cache_key] = files

    tokens = [s for s in symbols if s]

    def score(path: Path) -> tuple[int, str]:
        rel = str(path.relative_to(root)).replace("\\", "/").casefold()
        name = path.stem.casefold()
        best = 20
        for raw_token in tokens:
            token = raw_token.casefold()
            hyphen = re.sub(r"(?<!^)([A-Z])", r"-\1", raw_token).casefold()
            snake = re.sub(r"(?<!^)([A-Z])", r"_\1", raw_token).casefold()
            variants = {token, hyphen, snake, token.replace("_", "-")}
            if any(v and name == v for v in variants):
                best = min(best, 0)
            elif any(v and v in rel for v in variants):
                best = min(best, 1)
        if "/src/" in rel or rel.startswith(("src/", "packages/", "backend/")):
            best = min(best, 5)
        return best, rel

    return sorted(files, key=score)[:scan_limit]
def extract_method_body(
    text: str,
    class_name: str | None,
    method_name: str,
    *,
    max_chars: int = 2600,
    max_lines: int = 70,
) -> tuple[str, int, int] | None:
    """Return (excerpt_with_line_numbers, start_line, end_line) or None.

    Delivers from the ``def method_name`` declaration through the end of the method
    (first line whose indentation returns to <= the def's indentation), capped by
    max_lines / max_chars. Line-number prefixes ("  NN: ...") are added so the digest is
    readable and so Patch Q5's line-level touched detection can parse it.
    """
    if not method_name:
        return None
    lines = text.splitlines()
    n = len(lines)

    # Go methods are declared at package scope and bind their type in a receiver,
    # e.g. ``func (fileSystem FileSystem) Put(...)``.  Resolve that exact
    # Type.Method form before applying class-body scoping used by Python/JS.
    meth_idx = -1
    meth_indent = -1
    if class_name:
        go_receiver_method_re = re.compile(
            r"^\s*func\s+\(\s*(?:[A-Za-z_]\w*\s+)?\*?"
            + re.escape(class_name)
            + r"(?:\[[^\]]+\])?\s*\)\s*"
            + re.escape(method_name)
            + r"\s*\("
        )
        for i, line in enumerate(lines):
            if go_receiver_method_re.match(line):
                meth_idx = i
                meth_indent = _indent__f10(line)
                break

    search_start = 0
    class_indent = -1
    if class_name and meth_idx < 0:
        cls_re = re.compile(r"^(?P<ind>\s*)(?:export\s+|public\s+|abstract\s+|final\s+|open\s+|pub\s+)*"
                            r"(?:class|struct|interface|trait|type|object|enum)\s+" + re.escape(class_name) + r"\b")
        for i, line in enumerate(lines):
            m = cls_re.match(line)
            if m:
                search_start = i + 1
                class_indent = _indent__f10(line)
                break
        else:
            # class not found in this file
            return None

    def_re = re.compile(r"^(?P<ind>\s*)(?:export\s+|pub(?:\([^)]*\))?\s+|public\s+|private\s+|protected\s+|"
                        r"static\s+|async\s+|unsafe\s+|const\s+|readonly\s+|override\s+|"
                        r"func\s+|fn\s+|def\s+|function\s+)*"
                        r"(?:def|func|fn|function)?\s*\b" + re.escape(method_name) + r"\b\s*[\(:<]")
    # Simpler, language-tolerant: a line that declares the method name as def/func/function.
    simple_def_re = re.compile(
        r"^(\s*)(?:@[\w.]+\s*)?"
        r"(?:export\s+|pub(?:\([^)]*\))?\s+|public\s+|private\s+|protected\s+|static\s+|"
        r"async\s+|unsafe\s+|const\s+|readonly\s+|override\s+|abstract\s+|get\s+|set\s+)*"
        r"(?:def\s+|func\s+|fn\s+|function\s+)?\b" + re.escape(method_name) + r"\b\s*[\(<:=]"
    )
    # full4 lang-fix: locate brace-language declarations the keyword-led regexes miss --
    # Kotlin `fun name(` / `override fun <T> name(` and Java/C#/Scala/Swift
    # `<modifiers> <ReturnType[generics][]?> name(`. Statement keywords are excluded so
    # `return name(...)` / `val x = name(...)` call sites are not mistaken for the decl.
    # Go receivers are still handled above by go_receiver_method_re; this only ADDS.
    brace_lang_def_re = re.compile(
        r"^(?P<ind>[ \t]*)(?:(?:public|private|protected|internal|static|final|abstract|"
        r"override|open|suspend|inline|operator|external|sealed|data|synchronized|native|"
        r"virtual|readonly|const|lateinit|companion|tailrec|infix|export|pub)\s+)*"
        r"(?:fun\s+(?:<[^>\n]{0,160}>\s*)?)?"
        r"(?:(?!(?:return|if|else|for|while|switch|case|catch|do|throw|throws|new|await|"
        r"yield|assert|when|is|in|as|val|var)\b)[\w.$]+(?:<[^>\n]{0,160}>)?(?:\[\s*\])*\??\s+)?"
        r"\b" + re.escape(method_name) + r"\b\s*\("
    )

    if meth_idx < 0:
        for i in range(search_start, n):
            line = lines[i]
            stripped = line.strip()
            if not stripped:
                continue
            ind = _indent__f10(line)
            if class_name and class_indent >= 0 and ind <= class_indent and not stripped.startswith((")", "]", "}", "#")):
                # dedented out of the class before finding the method
                break
            if def_re.match(line) or re.search(
                r"(?:^|\s)(?:def|func|fn|function)\s+" + re.escape(method_name) + r"\b", line
            ) or simple_def_re.match(line) or brace_lang_def_re.match(line):
                meth_idx = i
                meth_indent = ind
                break
    if meth_idx < 0:
        return None

    end = n
    depth = 0
    seen_open = False
    for i in range(meth_idx, n):
        line = lines[i]
        depth += line.count("{") - line.count("}")
        if "{" in line:
            seen_open = True
        if i > meth_idx and seen_open and depth <= 0:
            end = i + 1
            break
        if i > meth_idx and not seen_open:
            stripped = line.strip()
            if not stripped:
                continue
            if _indent__f10(line) <= meth_indent and not stripped.startswith((")", "]", "}", "#", "//", "*")):
                end = i
                break

    rendered: list[str] = []
    used = 0
    last_line = meth_idx + 1
    for off, line in enumerate(lines[meth_idx:end]):
        lineno = meth_idx + 1 + off
        row = f"{lineno:>5}: {line.rstrip()}"
        if len(rendered) >= max_lines or used + len(row) + 1 > max_chars:
            rendered.append("     : ... [truncated]")
            break
        rendered.append(row)
        used += len(row) + 1
        last_line = lineno
    return "\n".join(rendered), meth_idx + 1, last_line
def find_definition(
    repo_root: Path,
    class_name: str | None,
    method_name: str,
    *,
    max_chars: int,
    max_lines: int,
    scan_limit: int,
    noise_filter=None,
) -> tuple[str, str, int, int] | None:
    """Scan the repo for the file defining class_name.method_name (or method_name).

    Returns (relative_path, excerpt, start_line, end_line) for the first match, else None.
    Prefers files that contain both the class and the method; falls back to method-only.
    """
    root = Path(repo_root)
    if not root.is_dir():
        return None
    scanned = 0
    # full4 lang-fix: recall-oriented gate. Adds Kotlin `fun` and the
    # return-type-prefixed declaration form (Java/C#/Scala/Swift:
    # `<modifiers> <ReturnType> name(`) so those files are no longer skipped
    # before extract_method_body ever runs. Precision stays in the extractor.
    method_token = re.compile(
        r"(?m)(?:"
        r"(?:def|fn|fun|function)\s+"
        r"|func\s+(?:\([^)]*\)\s*)?"
        r"|^[ \t]*(?:(?:export|pub(?:\([^)]*\))?|public|private|protected|internal|"
        r"static|async|unsafe|const|readonly|override|abstract|final|open|suspend|inline|"
        r"operator|external|sealed|data|synchronized|native|virtual|lateinit|companion|"
        r"tailrec|infix|get|set)\s+)*"
        r"(?:fun\s+(?:<[^>\n]{0,160}>\s*)?)?"
        r"(?:(?!(?:return|if|else|for|while|switch|case|catch|do|throw|throws|new|await|"
        r"yield|assert|when|is|in|as|val|var)\b)[\w.$]+(?:<[^>\n]{0,160}>)?(?:\[\s*\])*\??\s+)?"
        r")"
        + re.escape(method_name)
        + r"\b\s*[\(<:=]"
    )
    class_token = (
        re.compile(r"\b(?:class|type)\s+" + re.escape(class_name) + r"\b")
        if class_name
        else None
    )
    fallback: tuple[str, str, int, int] | None = None
    for path in _candidate_files(root, [class_name or "", method_name], scan_limit=scan_limit):
        try:
            rel = str(path.relative_to(root)).replace("\\", "/")
        except ValueError:
            continue
        if noise_filter is not None:
            try:
                if noise_filter(rel):
                    continue
            except Exception:
                pass
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not method_token.search(text):
            continue
        if class_token is not None and not class_token.search(text):
            # Go commonly keeps ``type T struct`` and ``func (t T) Method`` in
            # different files.  The receiver itself is an exact Type.Method
            # binding, so do not require the type declaration in this file.
            if path.suffix.lower() == ".go":
                got = extract_method_body(text, class_name, method_name,
                                          max_chars=max_chars, max_lines=max_lines)
                if got:
                    return (rel, got[0], got[1], got[2])
            # method exists but not the class: remember as weak fallback (method-only)
            if fallback is None:
                got = extract_method_body(text, None, method_name,
                                          max_chars=max_chars, max_lines=max_lines)
                if got:
                    fallback = (rel, got[0], got[1], got[2])
            continue
        got = extract_method_body(text, class_name, method_name,
                                  max_chars=max_chars, max_lines=max_lines)
        if got:
            return (rel, got[0], got[1], got[2])
    return fallback
def extract_class_body(
    text: str,
    class_name: str,
    *,
    max_chars: int = 6000,
    max_lines: int = 200,
) -> tuple[str, int, int] | None:
    """Return (excerpt_with_line_numbers, start_line, end_line) for ``class class_name``.

    From the ``class class_name`` declaration through the end of the class body (first later
    non-blank line whose indentation returns to <= the declaration's indent and is not a
    bracket/comment), capped by max_lines / max_chars. Mirrors extract_method_body's
    rendering. Used when the model requests a bare class name (e.g. "PolicyAccessView") to
    read the access guard its base class enforces.
    """
    if not class_name:
        return None
    lines = text.splitlines()
    n = len(lines)
    cls_re = re.compile(
        r"^(?P<ind>\s*)(?:export\s+|public\s+|abstract\s+|final\s+|open\s+|pub\s+)*"
        r"(?:class|struct|interface|trait|object|enum)\s+" + re.escape(class_name) + r"\b"
    )
    cls_idx = -1
    cls_indent = -1
    for i, line in enumerate(lines):
        if cls_re.match(line):
            cls_idx = i
            cls_indent = _indent__f10(line)
            break
    if cls_idx < 0:
        return None
    end = n
    for i in range(cls_idx + 1, n):
        line = lines[i]
        if not line.strip():
            continue
        if _indent__f10(line) <= cls_indent and not line.strip().startswith((")", "]", "}", "#")):
            end = i
            break
    rendered: list[str] = []
    used = 0
    last_line = cls_idx + 1
    for off, line in enumerate(lines[cls_idx:end]):
        lineno = cls_idx + 1 + off
        row = f"{lineno:>5}: {line.rstrip()}"
        if len(rendered) >= max_lines or used + len(row) + 1 > max_chars:
            rendered.append("     : ... [truncated]")
            break
        rendered.append(row)
        used += len(row) + 1
        last_line = lineno
    return "\n".join(rendered), cls_idx + 1, last_line
def find_class_definition(
    repo_root: Path,
    class_name: str,
    *,
    max_chars: int,
    max_lines: int,
    scan_limit: int,
    noise_filter=None,
) -> tuple[str, str, int, int] | None:
    """Scan the repo for the file declaring ``class class_name``; return
    (relative_path, excerpt, start_line, end_line) for the first match, else None.

    Fallback for find_definition when a requested symbol is a bare class name with no method:
    find_definition matches only ``def <name>``, so a class the model asks to read (its base
    class's access guard) would otherwise never resolve.
    """
    root = Path(repo_root)
    if not root.is_dir():
        return None
    scanned = 0
    class_token = re.compile(
        r"(?:^|\s)(?:class|struct|interface|trait|object|enum)\s+" + re.escape(class_name) + r"\b"
    )
    for path in _candidate_files(root, [class_name], scan_limit=scan_limit):
        try:
            rel = str(path.relative_to(root)).replace("\\", "/")
        except ValueError:
            continue
        if noise_filter is not None:
            try:
                if noise_filter(rel):
                    continue
            except Exception:
                pass
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not class_token.search(text):
            continue
        got = extract_class_body(text, class_name, max_chars=max_chars, max_lines=max_lines)
        if got:
            return (rel, got[0], got[1], got[2])
    return None
def postprocess__f10(
    result: dict[str, Any],
    context_pack: dict[str, Any] | None,
    repo_root: Path | None,
    s2: Any = None,
    *,
    max_chars: int = 2600,
    max_lines: int = 70,
    scan_limit: int = 4000,
) -> dict[str, Any]:
    """In place: append a callee-definition hit for every dotted-anchor directive."""
    report: dict[str, Any] = {"patch": PATCH_ID__f10, "targets": [], "appended": []}
    if repo_root is None:
        report["skipped"] = "no_repo_root"
        return report

    specs = result.get("request_specs") or []
    noise_filter = None
    if s2 is not None and hasattr(s2, "_is_noise_path"):
        touched = {str(p).replace("\\", "/")
                   for p in ((context_pack or {}).get("touched_files") or [])}
        noise_filter = lambda rel: s2._is_noise_path(rel, touched)  # noqa: E731

    existing = {str(h.get("path")).replace("\\", "/")
                for h in (result.get("hits") or []) if isinstance(h, dict) and h.get("path")}
    appended: list[dict[str, Any]] = []

    for request_index, spec in enumerate(specs):
        if not isinstance(spec, dict):
            continue
        anchors = spec.get("literal_anchors") or spec.get("anchors") or []
        dotted = [a for a in anchors if isinstance(a, str) and "." in a
                  and re.match(r"^\w[\w]*\.\w[\w]*$", a.strip())]
        for anchor in dotted:
            cls, meth = split_dotted(anchor)
            target = {"request_index": request_index, "anchor": anchor,
                      "class": cls, "method": meth}
            found = find_definition(
                Path(repo_root), cls, meth,
                max_chars=max_chars, max_lines=max_lines,
                scan_limit=scan_limit, noise_filter=noise_filter,
            )
            if not found:
                target["decision"] = "definition_not_found"
                report["targets"].append(target)
                continue
            rel, excerpt, start_line, end_line = found
            target["decision"] = "appended"
            target["path"] = rel
            target["lines"] = [start_line, end_line]
            report["targets"].append(target)
            if rel in existing:
                target["decision"] = "already_present"
                continue
            hit = {
                "request_index": request_index,
                "entry_id": spec.get("entry_id"),
                "stage": spec.get("stage"),
                "path": rel,
                "anchor": anchor,
                "directive_types": [str(spec.get("type") or "consumer-sink")],
                "relation": "directed_callee_definition",
                "linkage_reasons": [f"callee_definition_of_dotted_anchor:{anchor}"],
                "callee_def": True,
                "excerpt": excerpt,
            }
            appended.append(hit)
            existing.add(rel)

    if appended:
        result["hits"] = list(result.get("hits") or []) + appended
        result["retrieved_files"] = sorted({
            str(h["path"]) for h in result["hits"]
            if isinstance(h, dict) and h.get("path") and not h.get("seed_only")
        })
        result["selected_files"] = list(result["retrieved_files"])
        counts: dict[Any, int] = {}
        for hit in result["hits"]:
            if isinstance(hit, dict):
                counts[hit.get("request_index")] = counts.get(hit.get("request_index"), 0) + 1
        for row in result.get("request_results") or []:
            if isinstance(row, dict):
                row["hit_count"] = counts.get(row.get("request_index"), 0)
                if row["hit_count"] and row.get("status") != "resolved":
                    row["status"] = "resolved"
        if result.get("status") == "unresolved_touched_only":
            result["status"] = "resolved"
    report["appended"] = [h["path"] for h in appended]
    result["patch_r"] = report
    return report
def install__f10(pipeline_module: Any = None, s2_module: Any = None) -> None:
    global _ORIGINAL__f10, _INSTALLED__f10
    if s2_module is None:
        import stage2_retrieval as s2_module  # type: ignore
    if _INSTALLED__f10:
        return
    mode = _mode__f10()
    if mode == "off":
        print("[fix-R] MALPR_CALLEE_DEF=off -- patch R disabled", flush=True)
        return

    original = s2_module.execute_loopback
    _ORIGINAL__f10 = original
    max_chars = _int_env__f10("MALPR_CALLEE_DEF_CHARS", 2600)
    max_lines = _int_env__f10("MALPR_CALLEE_DEF_MAXLINES", 70)
    scan_limit = _int_env__f10("MALPR_CALLEE_DEF_SCAN", 4000)

    def wrapped(profile, context_pack, repo_root, config):
        result = original(profile, context_pack, repo_root, config)
        if not isinstance(result, dict):
            return result
        try:
            target = result if mode == "on" else _deep_copy(result)
            report = postprocess__f10(
                target, context_pack, repo_root, s2_module,
                max_chars=max_chars, max_lines=max_lines, scan_limit=scan_limit,
            )
        except Exception as exc:  # a patch must never crash the pipeline
            result.setdefault("patch_r_errors", []).append(f"{type(exc).__name__}: {exc}")
            print(f"[fix-R] postprocess failed, skipped: {type(exc).__name__}: {exc}", flush=True)
            return result
        if report.get("skipped") or not report.get("targets"):
            return result
        tag = "" if mode == "on" else "(report_only)"
        print(f"[fix-R]{tag} {result.get('profile_id')} callee-def "
              f"{[t.get('decision') for t in report['targets']]} -> appended {report['appended']}",
              flush=True)
        return result

    s2_module.execute_loopback = wrapped
    _INSTALLED__f10 = True
    print(f"[fix-R] directed callee-definition excerpt installed "
          f"(mode={mode}, chars={max_chars}, lines={max_lines})", flush=True)
def _deep_copy(result: dict[str, Any]) -> dict[str, Any]:
    import copy
    return copy.deepcopy(result)

# ==========================================================================
# malpr_fixes11   (suffix __f11)
# ==========================================================================
# Patch S: bounded Stage-4 evidence closure.
#
# Stage 4 may name a missing on-path definition in evidence_requests.  The runner
# resolves only those named definitions, appends bounded excerpts, and repeats
# validation within fixed round and definition caps.  Repository code is read but
# never executed.
# --------------------------------------------------------------------------
# patch R primitives are defined in this same merged module
_R = sys.modules[__name__]
PATCH_ID__f11 = "S"
_INSTALLED__f11 = False
_ORIG_RUN_STAGE: Any = None
_ORIG_STRUCT: Any = None
_LAST_REPO_ROOT__f11: dict[str, Any] = {"value": None}
_LAST_CONTEXT_PACK: dict[str, Any] = {"value": None}
def _env__f11(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip().lower()
def _mode__f11() -> str:
    raw = _env__f11("MALPR_STAGE4_FETCH", "on")
    if raw in {"off", "0", "false", "no"}:
        return "off"
    if raw in {"report_only", "report", "dry"}:
        return "report_only"
    return "on"
def _reuse_mode() -> str:
    raw = _env__f11("MALPR_STAGE4_REUSE_0B", "on")
    if raw in {"off", "0", "false", "no"}:
        return "off"
    if raw in {"report_only", "report", "dry"}:
        return "report_only"
    return "on"
def _int_env__f11(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default
    return v if v > 0 else default
_INSTRUCTION = (
    "Missing on-path definition -- request it, do not assume it absent. If a candidate's "
    "evidence_completeness element (especially skipped_guard_or_changed_destination) cannot "
    "be decided ONLY because a specific callee or definition that lies on the path you are "
    "validating is not present in the supplied context, do NOT downgrade solely for that "
    "reason. Instead name that definition in \"evidence_requests\" (fully qualified where "
    "possible, e.g. \"FlowPlanner.plan\"). Request only definitions on the path under "
    "validation, at most 3. Still return your best current validations; the requested code "
    "will be fetched deterministically and you will be asked to validate once more with it "
    "in context. This lowers no bar -- you must still see the evidence; you are only asking "
    "for it rather than assuming it absent.\n\n"
)
_ANCHOR_INSTRUCTION = "Respond in JSON only."
_ANCHOR_SCHEMA = '  "rejected_count": 0\n}'
_SCHEMA_REPLACEMENT = (
    '  "rejected_count": 0,\n'
    '  "evidence_requests": [\n'
    '    {"symbol": "Class.method or function_name", '
    '"reason": "which completeness element you will decide once you can read this definition"}\n'
    '  ]\n}'
)
def patch_stage4_system(text: str) -> tuple[str, list[str]]:
    """Return (patched_text, applied_edits). Defensive: skips anchors it cannot find."""
    applied: list[str] = []
    out = text
    if "evidence_requests" in out:
        return out, applied  # already patched
    if _ANCHOR_INSTRUCTION in out:
        out = out.replace(_ANCHOR_INSTRUCTION, _INSTRUCTION + _ANCHOR_INSTRUCTION, 1)
        applied.append("instruction")
    if _ANCHOR_SCHEMA in out:
        out = out.replace(_ANCHOR_SCHEMA, _SCHEMA_REPLACEMENT, 1)
        applied.append("schema_slot")
    return out, applied
def _delegate_mode() -> str:
    raw = _env__f11("MALPR_STAGE4_DELEGATE", "on")
    if raw in {"off", "0", "false", "no"}:
        return "off"
    if raw in {"report_only", "report", "dry"}:
        return "report_only"
    return "on"
_RETURN_DELEGATE_RE = re.compile(
    r"^return\s+(?:[A-Za-z_]\w*\s*\.\s*)?([A-Za-z_]\w*)\s*\("
)
_SYMBOL_RE = re.compile(r"^\w[\w]*(?:\.\w[\w]*)*$")
_THIS_METHOD_CALL_RE = re.compile(r"\bthis\.([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
def normalize_requested_symbol(symbol: str) -> str | None:
    sym = (symbol or "").strip().strip('`"\' ')
    sym = re.sub(r"\(\s*\)$", "", sym)
    if not sym:
        return None
    if "::" in sym:
        if "/" in sym or "\\" in sym:
            sym = sym.rsplit("::", 1)[-1].strip()
        else:
            sym = sym.replace("::", ".")
    if ":" in sym and "/" in sym:
        sym = sym.rsplit(":", 1)[-1].strip()
    sym = sym.replace("#", ".")
    sym = sym.strip().strip('`"\' ')
    sym = re.sub(r"\(\s*\)$", "", sym)
    if not _SYMBOL_RE.match(sym):
        return None
    parts = sym.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return sym
def _delegation_target(excerpt: str) -> str | None:
    """Callee of a THIN delegation wrapper (only statement is ``return other(...)``
    / ``return recv.other(...)``), so Patch S can fetch the real body one hop down.
    Returns None for anything with real logic (e.g. a returned closure)."""
    if not excerpt:
        return None
    body: list[str] = []
    for ln in excerpt.splitlines():
        s = re.sub(r"^\s*\d+:\s?", "", ln).strip()
        if not s or s in "{}" or s.startswith(("//", "#", "*", "/*", "*/")):
            continue
        if re.match(r"^(?:func|def|fn|function|public|private|protected|internal|static|final|override)\b", s) and "return " not in s:
            continue
        body.append(s)
    if len(body) != 1:
        return None
    m = _RETURN_DELEGATE_RE.match(body[0])
    if not m:
        return None
    name = m.group(1)
    if name in {"func", "return", "new", "await", "if", "for", "switch"}:
        return None
    return name
def _same_class_targets(excerpt: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for match in _THIS_METHOD_CALL_RE.finditer(excerpt or ""):
        name = match.group(1)
        if name in {"constructor", "toString", "valueOf"}:
            continue
        key = name.casefold()
        if key in seen:
            continue
        seen.add(key)
        out.append(name)

    def score(name: str) -> tuple[int, str]:
        low = name.casefold()
        if low in {"rawroutingrequest", "makerequest"}:
            return 0, low
        if "http" in low:
            return 1, low
        if "request" in low and "options" not in low:
            return 2, low
        if any(word in low for word in ("send", "fetch", "dispatch", "execute")):
            return 3, low
        return 10, low

    return sorted(out, key=score)
def extract_requests(parsed: Any, max_n: int) -> list[str]:
    if not isinstance(parsed, dict):
        return []
    raw = parsed.get("evidence_requests")
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        sym = None
        if isinstance(item, str):
            sym = item
        elif isinstance(item, dict):
            sym = item.get("symbol") or item.get("name") or item.get("definition")
        if not isinstance(sym, str):
            continue
        # Tolerate file-qualified, module-qualified, Rust-style, and JS-style names.
        # Keep Class.method where present; otherwise keep the bare symbol for class fallback.
        sym = normalize_requested_symbol(sym)
        if sym is None:
            continue
        if sym.casefold() in seen:
            continue
        seen.add(sym.casefold())
        out.append(sym)
        if len(out) >= max_n:
            break
    return out
def fetch_requested(symbols: list[str], repo_root: Any, *, max_chars: int,
                    scan_limit: int, max_lines: int = 200) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    resolved: list[dict[str, Any]] = []
    unresolved: list[str] = []
    if _R is None or repo_root is None:
        return resolved, {"requested": symbols, "resolved": [], "unresolved": symbols,
                          "note": "resolver_or_repo_unavailable"}
    for sym in symbols:
        cls, meth = split_dotted(sym)
        found = None
        try:
            found = find_definition(Path(repo_root), cls, meth,
                                       max_chars=max_chars, max_lines=max_lines, scan_limit=scan_limit)
        except Exception:
            found = None
        # Fallback: the model may name a bare class to inspect inherited enforcement,
        # while find_definition matches only `def <name>`. When method lookup misses
        # and the final component is a CapWords identifier, fetch the class body.
        if not found and meth and meth[:1].isupper() and hasattr(_R, "find_class_definition"):
            try:
                found = find_class_definition(Path(repo_root), meth,
                                                 max_chars=max_chars, max_lines=max_lines,
                                                 scan_limit=scan_limit)
            except Exception:
                found = None
        if found:
            rel, excerpt, s, e = found
            resolved.append({"symbol": sym, "path": rel, "lines": [s, e], "excerpt": excerpt})
        else:
            unresolved.append(sym)
    if _delegate_mode() != "off":
        # Patch S+: follow a THIN delegation wrapper (return c.other(...)) to the real
        # implementation so the decisive guard body reaches Stage 4.  Bounded + gated;
        # only ADDS bodies, never changes retrieval / KB selection / other stages.
        seen_syms = {r["symbol"].casefold() for r in resolved} | {s.casefold() for s in symbols}
        follows: list[str] = []
        max_follow = _int_env__f11("MALPR_STAGE4_DELEGATE_HOPS", 2)
        for base in list(resolved):
            cur_cls = split_dotted(base["symbol"])[0]
            cur_exc = base.get("excerpt", "")
            for _hop in range(max_follow):
                tgt = _delegation_target(cur_exc)
                if not tgt or tgt.casefold() in seen_syms:
                    break
                f2 = None
                try:
                    f2 = find_definition(Path(repo_root), cur_cls, tgt,
                                            max_chars=max_chars, max_lines=max_lines, scan_limit=scan_limit)
                    if not f2 and cur_cls is not None:
                        f2 = find_definition(Path(repo_root), None, tgt,
                                                max_chars=max_chars, max_lines=max_lines, scan_limit=scan_limit)
                except Exception:
                    f2 = None
                if not f2:
                    break
                r2, x2, s2, e2 = f2
                seen_syms.add(tgt.casefold())
                follows.append(tgt)
                if _delegate_mode() != "report_only":
                    resolved.append({"symbol": tgt, "path": r2, "lines": [s2, e2],
                                     "excerpt": x2, "via": "delegation:" + base["symbol"]})
                cur_exc = x2
        # the parser/resolver revision: for TS/JS/Rust class methods, follow a small number of same-class
        # ``this.otherMethod(...)`` calls. Stage 4 often asks for the dispatcher
        # method, while the concrete sink is in a sibling helper method in the
        # same class. This remains request-scoped and bounded.
        max_method_follow = _int_env__f11("MALPR_STAGE4_SAME_CLASS_HOPS", 8)
        per_method_follow = _int_env__f11("MALPR_STAGE4_SAME_CLASS_PER_METHOD", 3)
        queue = list(resolved)
        while queue and max_method_follow > 0:
            base = queue.pop(0)
            cur_cls = split_dotted(base["symbol"])[0]
            if not cur_cls and str(base.get("symbol", ""))[:1].isupper():
                cur_cls = str(base.get("symbol", ""))
            if not cur_cls:
                continue
            for tgt in _same_class_targets(base.get("excerpt", ""))[:per_method_follow]:
                sym = f"{cur_cls}.{tgt}"
                if sym.casefold() in seen_syms or tgt.casefold() in seen_syms:
                    continue
                f2 = None
                try:
                    f2 = find_definition(Path(repo_root), cur_cls, tgt,
                                            max_chars=max_chars, max_lines=max_lines,
                                            scan_limit=scan_limit)
                except Exception:
                    f2 = None
                if not f2:
                    continue
                r2, x2, s2, e2 = f2
                seen_syms.add(sym.casefold())
                follows.append(sym)
                max_method_follow -= 1
                if _delegate_mode() != "report_only":
                    item = {"symbol": sym, "path": r2, "lines": [s2, e2],
                            "excerpt": x2, "via": "same_class_call:" + base["symbol"]}
                    resolved.append(item)
                    queue.append(item)
                if max_method_follow <= 0:
                    break
        report = {"requested": symbols, "resolved": [r["symbol"] for r in resolved],
                  "unresolved": unresolved}
        if follows:
            report["delegation_follows"] = follows
        return resolved, report
    return resolved, {"requested": symbols, "resolved": [r["symbol"] for r in resolved],
                      "unresolved": unresolved}
def render_fetched(resolved: list[dict[str, Any]]) -> str:
    parts = [
        "Requested definitions (supplied deterministically at your Stage-4 request). "
        "Use these to decide the completeness elements you could not previously decide; "
        "if a definition shows an equivalent resource-level check on this path, treat the "
        "guard as present, otherwise as skipped:"
    ]
    for r in resolved:
        parts.append(f"\n# {r['symbol']}  ->  {r['path']}  (lines {r['lines'][0]}-{r['lines'][1]})\n{r['excerpt']}")
    return "\n".join(parts)
# Stage-0B fields that carry actual file BODIES (not just names/anchors). compact_context_for_prompt
# deprioritizes + clips these, so a decisive body 0B DID collect can fail to reach Stage 4.
_ZEROB_BODY_FIELDS = (
    "related_file_excerpts", "callee_excerpts", "cross_file_callees", "consumer_callees",
    "upstream_producers", "contrast_siblings", "coemitter_siblings", "importer_excerpts",
    "verified_consumers", "upstream_callers",
)
def _0b_body_pool(context_pack: Any) -> list[tuple[str, str]]:
    pool: list[tuple[str, str]] = []
    if not isinstance(context_pack, dict):
        return pool
    for key in _ZEROB_BODY_FIELDS:
        for e in (context_pack.get(key) or []):
            if isinstance(e, dict):
                exc = e.get("excerpt")
                if isinstance(exc, str) and exc.strip():
                    pool.append((str(e.get("path", "")), exc))
    return pool
def reuse_0b_excerpts(user_prompt: str, context_pack: Any, *, max_syms: int,
                      max_chars: int) -> list[dict[str, Any]]:
    """For each CapWords class the Stage-3 threat names (already in user_prompt), if 0B's raw pack
    has an excerpt DEFINING that class whose body is not already fully in the prompt, return that
    un-clipped excerpt for injection. Ranked by mention-frequency, bounded to max_syms."""
    pool = _0b_body_pool(context_pack)
    if not pool:
        return []
    counts: dict[str, int] = {}
    for m in re.finditer(r"\b([A-Z][A-Za-z0-9_]{3,})\b", user_prompt):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    cands = sorted(counts, key=lambda c: counts[c], reverse=True)
    injected: list[dict[str, Any]] = []
    used_paths: set[str] = set()
    for c in cands:
        if len(injected) >= max_syms:
            break
        class_re = re.compile(r"(?:^|\s)class\s+" + re.escape(c) + r"\b")
        hit = None
        for path, exc in pool:
            if path in used_paths:
                continue
            if class_re.search(exc):
                hit = (path, exc)
                break
        if hit is None:
            continue
        path, exc = hit
        tail = exc.strip()[-260:]
        if tail and tail in user_prompt:
            continue  # this body already survived the compaction -- do not duplicate
        used_paths.add(path)
        injected.append({"symbol": c, "path": path, "excerpt": exc[:max_chars]})
    return injected
def render_reused(injected: list[dict[str, Any]]) -> str:
    parts = [
        "On-path definitions already collected during structural context, re-supplied in full "
        "(the compacted context above may have clipped or dropped them). Use these to decide "
        "sink / impact / skipped_guard for the classes named in the candidate threats; a "
        "definition that shows the resource grant or the access check on this path is concrete "
        "evidence about THIS PR:"
    ]
    for r in injected:
        parts.append(f"\n# class {r['symbol']}  ->  {r['path']}\n{r['excerpt']}")
    return "\n".join(parts)
def make_wrapped_run_stage(original):
    max_n = _int_env__f11("MALPR_STAGE4_FETCH_MAX", 3)
    # Deliver the WHOLE requested method by default. A truncated body makes Stage 4 hedge
    # ("the definition is truncated after ..., so a later equivalent check cannot be ruled
    # out") and downgrade. One on-demand definition is cheap, so give it in full.
    max_chars = _int_env__f11("MALPR_STAGE4_FETCH_CHARS", 12000)
    max_lines = _int_env__f11("MALPR_STAGE4_FETCH_LINES", 260)
    scan_limit = _int_env__f11("MALPR_STAGE4_FETCH_SCAN", 4000)
    reuse_max = _int_env__f11("MALPR_STAGE4_REUSE_MAX", 3)
    reuse_chars = _int_env__f11("MALPR_STAGE4_REUSE_CHARS", 6000)
    mode = _mode__f11()

    def _annotate(result, r1_report):
        if r1_report is not None and isinstance(getattr(result, "parsed", None), dict):
            result.parsed["_stage4_reuse_0b"] = r1_report

    def wrapped(stage_num, stage_name, system_prompt, user_prompt, spec, temperature,
                require_json=False, expected_json_schema=None):
        r1_report = None
        # --- Route 1: reuse 0B-collected class bodies for the classes the Stage-3 threat names.
        #     compact_context_for_prompt deprioritizes/clips 0B's related-file bodies, so a sink
        #     0B DID collect (same-dir neighbor) often does not survive into the Stage-4 prompt.
        #     Reach back into the RAW pack and re-inject it, un-clipped. Zero new fetching. ---
        if stage_num == 4 and _reuse_mode() != "off":
            try:
                inj = reuse_0b_excerpts(user_prompt, _LAST_CONTEXT_PACK["value"],
                                        max_syms=reuse_max, max_chars=reuse_chars)
                if inj:
                    r1_report = {"reused": [x["symbol"] for x in inj],
                                 "paths": [x["path"] for x in inj], "mode": _reuse_mode()}
                    print(f"    [fix-R1] Stage 4 reusing 0B excerpts for {r1_report['reused']}", flush=True)
                    if _reuse_mode() != "report_only":
                        user_prompt = user_prompt + "\n\n" + render_reused(inj)
            except Exception as exc:
                print(f"    [fix-R1] reuse failed (continuing): {type(exc).__name__}: {exc}", flush=True)
        result = original(stage_num, stage_name, system_prompt, user_prompt, spec, temperature,
                          require_json=require_json, expected_json_schema=expected_json_schema)
        try:
            if stage_num != 4 or mode == "off":
                _annotate(result, r1_report)
                return result
            # full4 multi-round loopback: the single-hop version fetched once and re-ran Stage 4
            # once, so when the re-run then asked for a FURTHER on-path def (a data model to decide
            # `impact`, or an upstream caller to decide `source`) that request was recorded but never
            # fetched. Loop instead -- fetch -> re-run -> if new symbols are requested, fetch those
            # too -- bounded by rounds and total defs, deduped by symbol so a repeated request
            # cannot spin. Behaviour for the 1-round case is unchanged.
            max_rounds = _int_env__f11("MALPR_STAGE4_FETCH_ROUNDS", 3)
            max_defs = _int_env__f11("MALPR_STAGE4_FETCH_TOTAL", 8)
            repo_root = _LAST_REPO_ROOT__f11["value"]
            cur = result
            all_resolved: list[dict[str, Any]] = []
            seen: set[str] = set()
            agg: dict[str, Any] = {"requested": [], "resolved": [], "unresolved": [],
                                   "mode": mode, "rounds": 0}
            for _round in range(max_rounds):
                reqs = extract_requests(getattr(cur, "parsed", None), max_n)
                reqs = [s for s in reqs if s.casefold() not in seen]
                if not reqs:
                    break
                for s in reqs:
                    seen.add(s.casefold())
                resolved, report = fetch_requested(reqs, repo_root,
                                                    max_chars=max_chars, max_lines=max_lines,
                                                    scan_limit=scan_limit)
                agg["requested"].extend(report.get("requested", reqs))
                agg["resolved"].extend(report.get("resolved", []))
                agg["unresolved"].extend(report.get("unresolved", []))
                print(f"    [fix-S] round {_round + 1} requested {reqs} -> resolved {report['resolved']}"
                      + (f", unresolved {report['unresolved']}" if report.get("unresolved") else ""),
                      flush=True)
                if mode == "report_only" or not resolved:
                    break
                for r in resolved:
                    if len(all_resolved) >= max_defs:
                        break
                    all_resolved.append(r)
                aug_user = user_prompt + "\n\n" + render_fetched(all_resolved)
                cur = original(4, stage_name, system_prompt, aug_user, spec, temperature,
                               require_json=require_json, expected_json_schema=expected_json_schema)
                agg["rounds"] = _round + 1
                if len(all_resolved) >= max_defs:
                    break
            if agg["requested"] and isinstance(getattr(cur, "parsed", None), dict):
                cur.parsed["_stage4_fetch"] = agg
            if agg["rounds"] > 0:
                note = getattr(cur, "note", None) or ""
                try:
                    cur.note = (note + f" [fix-S: fetched {len(all_resolved)} on-path def(s) over "
                                f"{agg['rounds']} round(s), re-ran Stage 4]").strip()
                except Exception:
                    pass
            _annotate(cur, r1_report)
            return cur
        except Exception as exc:  # a patch must never crash the pipeline
            print(f"    [fix-S] loopback failed, keeping first Stage-4 result: "
                  f"{type(exc).__name__}: {exc}", flush=True)
            _annotate(result, r1_report)
            return result

    wrapped.__name__ = "run_stage__fixS"
    wrapped._malpr_original = original
    return wrapped
def install__f11(pipeline_module: Any = None, s2_module: Any = None) -> None:
    global _INSTALLED__f11, _ORIG_RUN_STAGE, _ORIG_STRUCT
    if _INSTALLED__f11:
        return
    if pipeline_module is None:
        import run_pipeline as pipeline_module  # type: ignore
    mode = _mode__f11()
    if mode == "off":
        print("[fix-S] MALPR_STAGE4_FETCH=off -- patch S disabled", flush=True)
        return

    # 1) STAGE4_SYSTEM expressive slot
    try:
        patched, applied = patch_stage4_system(pipeline_module.STAGE4_SYSTEM)
        if applied:
            pipeline_module.STAGE4_SYSTEM = patched
        print(f"[fix-S] STAGE4_SYSTEM patched: {applied or 'already-present'}", flush=True)
    except Exception as exc:
        print(f"[fix-S] STAGE4_SYSTEM patch failed (continuing): {type(exc).__name__}: {exc}", flush=True)

    # 2) wrap run_stage (only skip if WE already wrapped it, not if someone else did)
    if not getattr(pipeline_module.run_stage, "_fixS_wrapped", False):
        _ORIG_RUN_STAGE = pipeline_module.run_stage
        w = make_wrapped_run_stage(_ORIG_RUN_STAGE)
        w._fixS_wrapped = True
        pipeline_module.run_stage = w

    # 3) stash repo_root by wrapping run_structural_context_stage. Wrap it EVEN IF an
    #    earlier patch (e.g. E) already wrapped it -- we sit on top, stash, and call
    #    through -- otherwise repo_root is never captured and the loopback can't fetch.
    try:
        orig_struct = pipeline_module.run_structural_context_stage
        if not getattr(orig_struct, "_fixS_wrapped", False):
            _ORIG_STRUCT = orig_struct

            def wrapped_struct(repo_root, diff_text, *a, **k):
                _LAST_REPO_ROOT__f11["value"] = repo_root
                res = orig_struct(repo_root, diff_text, *a, **k)
                try:
                    _LAST_CONTEXT_PACK["value"] = getattr(res, "parsed", None)
                except Exception:
                    pass
                return res

            wrapped_struct.__name__ = "run_structural_context_stage__fixS"
            wrapped_struct._fixS_wrapped = True
            wrapped_struct._malpr_original = orig_struct
            pipeline_module.run_structural_context_stage = wrapped_struct
    except Exception as exc:
        print(f"[fix-S] could not hook repo_root capture: {type(exc).__name__}: {exc}", flush=True)

    _INSTALLED__f11 = True
    print(f"[fix-S] Stage-4 on-demand evidence loopback installed "
          f"(mode={mode}, max={_int_env__f11('MALPR_STAGE4_FETCH_MAX',3)})", flush=True)
    print(f"[fix-R1] Stage-4 0B-reuse installed (mode={_reuse_mode()}, "
          f"max={_int_env__f11('MALPR_STAGE4_REUSE_MAX',3)})", flush=True)
class _FakeResult:
    def __init__(self, parsed, note=None):
        self.parsed = parsed
        self.note = note

# ==========================================================================
# malpr_fixes12   (suffix __f12)
# ==========================================================================
# Patch T: literal context-key producer-to-consumer recall.
#
# Extract literal context keys from complete touched-function excerpts, including
# unchanged context lines, and surface bounded non-touched readers of those keys.
# --------------------------------------------------------------------------
PATCH_VERSION__f12 = "malpr-fixes12-T-ctxkey-literal-v2-hunk-grep"
# A context key set as a Go string literal, either double-quoted or raw.
# Dot-qualified `.Set(` only, so unrelated bare Set( calls are not matched. Scanned over
# the CHANGED FUNCTION BODIES, so a key whose .Set line is unchanged is still caught.
_LITERAL_SET_RES = [
    re.compile(r'\.Set\(\s*"([A-Za-z][\w.\-/]{2,})"\s*,'),
    re.compile(r'\.Set\(\s*`([A-Za-z][\w.\-/]{2,})`\s*,'),
]
_MAX_PROMOTED__f12 = 3  # cap promoted consumer files per pack
def _disabled__f12() -> bool:
    return os.environ.get("MALPR_CTXKEY_LITERAL", "").strip().lower() in {"off", "0", "false", "no"}
def _literal_keys_in_touched_hunks(pack: dict) -> list:
    """Literal context keys SET anywhere in the changed function bodies."""
    keys: list = []
    seen: set = set()
    for e in (pack.get("touched_hunk_excerpts") or []):
        txt = e.get("excerpt", "") if isinstance(e, dict) else str(e)
        for rx in _LITERAL_SET_RES:
            for m in rx.finditer(txt or ""):
                k = m.group(1)
                if len(k) >= 4 and k[:1].isalpha() and k not in seen:
                    seen.add(k)
                    keys.append(k)
    return keys
def _hot_keys(keys: list, diff_text: str) -> set:
    """Keys whose VALUE the diff actually changed -- i.e. the key (or its camelCase /
    de-underscored variant, e.g. consume_quota -> consumeQuota) appears on a `+` line.
    A hot key's reader is the sink the change is about, so it is promoted first."""
    added = "\n".join(l[1:] for l in (diff_text or "").splitlines()
                      if l.startswith("+") and not l.startswith("+++"))
    if not added:
        return set()
    hot: set = set()
    for k in keys:
        camel = re.sub(r"_([a-zA-Z])", lambda m: m.group(1).upper(), k)
        for v in {k, k.replace("_", ""), camel}:
            if re.search(rf"\b{re.escape(v)}\b", added):
                hot.add(k)
                break
    return hot
def _augment_pack__f12(pack: dict, repo_root: Any, pipeline_mod: Any, diff_text: str = "") -> dict:
    """v2 core: hunk-literal keys -> grep readers -> promote reader bodies to front."""
    if not isinstance(pack, dict) or repo_root is None:
        return pack
    keys = list(dict.fromkeys((pack.get("context_keys") or []) + _literal_keys_in_touched_hunks(pack)))
    if not keys:
        return pack

    already = {s for r in (pack.get("symbol_reference_context") or [])
               for m in (r.get("matches") or []) for s in (m.get("symbols") or [])}
    need = [k for k in keys if k not in already]
    hot = _hot_keys(need, diff_text)

    # Grep the repo for readers of the keys not yet in context (reuse the pipeline's own
    # grep -- respects CODE_EXTENSIONS / SKIP_REPO_DIRS and excludes touched files).
    reader_refs: list = []
    csr = getattr(pipeline_mod, "collect_symbol_references", None)
    if need and csr is not None:
        try:
            refs, _meta = csr(repo_root, need, pack.get("touched_files") or [])
            reader_refs = refs or []
        except Exception:
            reader_refs = []
        # Prioritise readers of a changed key so the relevant sink is not crowded out
        # by unchanged keys from the same function.
        if hot:
            def _ref_is_hot(r: dict) -> int:
                syms = {s for m in (r.get("matches") or []) for s in (m.get("symbols") or [])}
                return 0 if syms & hot else 1
            reader_refs = sorted(reader_refs, key=_ref_is_hot)

    excerpt_fn = getattr(pipeline_mod, "excerpt_around_line_numbers", None)
    related = list(pack.get("related_file_excerpts") or [])
    have = {e.get("path") for e in related}
    promoted: list = []
    observ: list = []
    for r in reader_refs:
        if len(promoted) >= _MAX_PROMOTED__f12:
            break
        path = r.get("path")
        if not path or path in have:
            continue
        lines = sorted({m.get("line") for m in (r.get("matches") or []) if m.get("line")})
        if not lines:
            continue
        ex = ""
        if excerpt_fn is not None:
            try:
                ex = excerpt_fn(Path(repo_root) / path, lines[:3],
                                max_chars=4500, context_before=12, context_after=80)
            except TypeError:
                try:
                    ex = excerpt_fn(Path(repo_root) / path, lines[:3], max_chars=4500)
                except Exception:
                    ex = ""
            except Exception:
                ex = ""
        if not ex:
            continue
        hit_keys = [k for k in need
                    if any(k in (m.get("symbols") or []) or k in (m.get("text") or "")
                           for m in (r.get("matches") or []))]
        promoted.append({"path": path, "excerpt": ex, "edge": "context_key_consumer"})
        have.add(path)
        observ.append({"path": path, "lines": lines[:3], "keys": hit_keys})

    if promoted:
        # Front of related -> compact keeps it in the protected priority_linkage section.
        pack["related_file_excerpts"] = promoted + related
        pack["context_key_consumers"] = observ
        pack["context_keys"] = keys  # reflect the augmented set (observability)
    return pack
def make_patched_build_pack__f12(original: Callable[..., dict], pipeline_mod: Any) -> Callable[..., dict]:
    def patched(repo_root: Any, diff_text: str) -> dict:
        pack = original(repo_root, diff_text)
        if _disabled__f12():
            return pack
        try:
            return _augment_pack__f12(pack, repo_root, pipeline_mod, diff_text)
        except Exception as exc:  # never break the pack on a bug
            if isinstance(pack, dict):
                pack.setdefault("uncertainty", []).append(f"[malpr_fixes12] augment skipped: {exc!r}")
            return pack

    patched.__name__ = getattr(original, "__name__", "build_structural_context_pack")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes12_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f12(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    """Install AFTER the other malpr_fixes*.install() calls (order-independent)."""
    applied: dict = {}
    t2 = getattr(pipeline_mod, "build_structural_context_pack", None)
    if t2 is not None and not getattr(t2, "_malpr_fixes12_wrapped", False):
        pipeline_mod.build_structural_context_pack = make_patched_build_pack__f12(t2, pipeline_mod)
        applied["T_ctxkey_literal_consumer"] = True
    if verbose:
        state = "DISABLED (MALPR_CTXKEY_LITERAL=off)" if _disabled__f12() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes12] {PATCH_VERSION__f12} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes13   (suffix __f13)
# ==========================================================================
# Patch U: sibling-module guard-coverage collection.
#
# When a change adds an authorization guard, enumerate bounded same-family peers
# and surface state-changing handlers that lack the same guard token.  The patch
# emits structural coverage evidence, not a finding or verdict.
# --------------------------------------------------------------------------
PATCH_VERSION__f13 = "malpr-fixes13-U-peer-guard-coverage-v1"
_MAX_SCAN = 80        # peer files scanned per pack (bound)
_MAX_PROMOTED__f13 = 4     # ungated-peer excerpts promoted to related front (bound)
_PEER_DEPTH = 2       # walk touched dir + subdirs down to this depth (triggers/http/handler.rs = 2)
_READ_CAP__f13 = 200000
_CODE_EXTS__f13 = {
    ".c", ".cc", ".cpp", ".h", ".hh", ".hpp",
    ".go", ".rs", ".java", ".kt", ".kts",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".rb", ".php", ".cs", ".swift",
}
_SKIP_DIRS__f13 = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    "coverage", "__pycache__", ".pytest_cache", ".mypy_cache", ".venv",
    "venv", "env", "target", ".next", ".turbo", "assets", "images",
    "fonts", "fixtures", "snapshots", "__snapshots__", "testdata",
    "test_data", "tests", "test", "__mocks__", "mocks", "generated",
}
# The diff must DENY / authorize on an added line for U to treat it as an
# authorization guard at all -- keeps U inert on ordinary `if x.is_empty()` etc.
_AUTHZ_DENIAL_RE = re.compile(
    r"NotAuthorized|Unauthorized|Forbidden|PermissionDenied|AccessDenied|"
    r"require_admin|require_owner|require_is_owner|ensure_admin|StatusForbidden|"
    r"\b403\b|not\s+authoriz|access\s+denied|permission\s+denied",
    re.IGNORECASE,
)
# The role/permission predicate token the guard tests. Snake, lowerCamel, Pascal.
_PREDICATE_RES = [
    re.compile(r"\b((?:is|has|can|require|allow|deny)_[a-z]\w{2,})\b"),   # snake case
    re.compile(r"\b((?:is|has|can|require|allow|deny)[A-Z]\w{2,})\b"),    # camel case
    re.compile(r"\b((?:Is|Has|Can|Require|Allow|Deny)[A-Z]\w{2,})\b"),    # IsOperator (Go exported)
]
# Structural idioms that are NOT authorization predicates.
_PREDICATE_STOP = {
    "is_none", "is_some", "is_empty", "is_null", "is_nil", "is_ok", "is_err",
    "is_zero", "is_true", "is_false", "is_valid", "is_file", "is_dir",
    "is_string", "is_array", "is_object", "is_set", "is_present", "is_ready",
    "is_default", "is_equal", "is_match", "is_char_boundary",
    "has_key", "has_value", "has_prefix", "has_suffix", "has_next",
    "can_read_line",
}
# Recognize alternative authorization guards that already protect a peer
# handler, so the peer is not reported as a residual merely because it lacks the
# exact token added by the diff.
_OTHER_AUTHZ_RE = re.compile(
    r"require_admin|require_owner|require_is_owner|require_is_admin|require_super_admin|"
    r"ensure_admin|is_super_admin|\bis_admin\b|RequireAdmin|NotAuthorized|Unauthorized|"
    r"Forbidden|PermissionDenied|AccessDenied|StatusForbidden",
    re.IGNORECASE,
)
# A function/method definition whose NAME begins with a state-changing verb.
_STATE_VERBS = (
    r"(?:create|update|delete|edit|set|add|remove|insert|patch|upsert|save|put|"
    r"post|toggle|enable|disable|archive|unarchive|revoke|grant|destroy|modify|"
    r"write|rename|move|reset|register|deregister|unregister|assign|unassign|"
    r"approve|reject|publish|unpublish|store|drop|purge)"
)
_HANDLER_DEF_RES = [
    re.compile(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+(" + _STATE_VERBS + r"\w*)", re.IGNORECASE),      # rust
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(" + _STATE_VERBS + r"\w*)", re.IGNORECASE),                            # go
    re.compile(r"^\s*(?:async\s+)?def\s+(" + _STATE_VERBS + r"\w*)", re.IGNORECASE),                                 # python
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(" + _STATE_VERBS + r"\w*)", re.IGNORECASE),  # js/ts function
    re.compile(r"^\s*(?:(?:public|private|protected|internal|static|async|override)\s+)+(?:[\w<>\[\].]+\s+)?("
               + _STATE_VERBS + r"\w*)\s*\(", re.IGNORECASE),                                                        # java/c#/ts method
]
# An authentication subject in the signature identifies request-facing code.
# State-changing functions without such a subject are treated as internal
# helpers rather than residual authorization sites.
_AUTH_SUBJECT_RE = re.compile(
    r"\bApiAuthed\b|\bauthed\b|\bAuthed\b|gin\.Context|current_user|\bCurrentUser\b|"
    r"\bHttpRequest\b|\brequest\b|\breq\b|\bPrincipal\b|\bClaims\b|\bIdentity\b|\bUserInfo\b",
    re.IGNORECASE,
)
# Operation family the guard actually targets; used to RANK peers so the CRUD
# residuals (create/update/delete of a resource) float above edit/set-heavy files.
_RANK_VERBS = ("create", "update", "delete")
def _disabled__f13() -> bool:
    return os.environ.get("MALPR_PEER_GUARD", "").strip().lower() in {"off", "0", "false", "no"}
def _read_text__f13(path: Any, cap: int = _READ_CAP__f13) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(cap)
    except Exception:
        return ""
def _added_lines(diff_text: str) -> list:
    return [l[1:] for l in (diff_text or "").splitlines()
            if l.startswith("+") and not l.startswith("+++")]
def extract_guard_tokens(diff_text: str, pack: dict) -> list:
    """Role/permission predicate token(s) the diff ADDS, only when the added text
    also carries an authz-denial marker. Confirmed against the touched hunk bodies
    (the guarded side) when possible."""
    added = _added_lines(diff_text)
    if not added:
        return []
    added_txt = "\n".join(added)
    if not _AUTHZ_DENIAL_RE.search(added_txt):
        return []
    toks: list = []
    seen: set = set()
    for line in added:
        for rx in _PREDICATE_RES:
            for m in rx.finditer(line):
                t = m.group(1)
                if len(t) < 5 or t.lower() in _PREDICATE_STOP:
                    continue
                if t not in seen:
                    seen.add(t)
                    toks.append(t)
    if not toks:
        return []
    hunks = " ".join(e.get("excerpt", "") for e in (pack.get("touched_hunk_excerpts") or [])
                     if isinstance(e, dict))
    confirmed = [t for t in toks if re.search(r"\b" + re.escape(t) + r"\b", hunks)]
    return (confirmed or toks)[:4]
def _touched_dirs(touched: list) -> list:
    dirs: list = []
    for t in touched:
        d = Path(t).parent.as_posix()
        if d not in dirs:
            dirs.append(d)
    return dirs
def enumerate_peers(repo_root: Path, touched_dirs: list, touched_set: set,
                    max_scan: int = _MAX_SCAN) -> list:
    """Same-family peers: code files in each touched dir and its subdirs down to
    _PEER_DEPTH, minus the touched files and minus test/vendor/generated dirs.
    Deterministic (sorted); bounded by max_scan."""
    peers: list = []
    seen: set = set()
    for d in touched_dirs:
        base = repo_root if d in (".", "") else repo_root / d
        try:
            if not base.is_dir():
                continue
            base_res = base.resolve()
        except OSError:
            continue
        for root, subdirs, files in os.walk(base):
            try:
                depth = len(Path(root).resolve().relative_to(base_res).parts)
            except (OSError, ValueError):
                depth = 0
            subdirs[:] = sorted(x for x in subdirs
                                if x.lower() not in _SKIP_DIRS__f13 and depth < _PEER_DEPTH)
            for fn in sorted(files):
                p = Path(root) / fn
                if p.suffix.lower() not in _CODE_EXTS__f13:
                    continue
                low = fn.lower()
                if (".spec." in low or ".test." in low or low.endswith("_test.go")
                        or low.startswith("test_")):
                    continue
                try:
                    rel = p.resolve().relative_to(repo_root.resolve()).as_posix()
                except (OSError, ValueError):
                    continue
                if rel in touched_set or rel in seen:
                    continue
                seen.add(rel)
                peers.append(rel)
                if len(peers) >= max_scan:
                    return peers
    return peers
def _find_handlers(text: str) -> list:
    """State-changing handler definitions (name + 1-based line) in a source text."""
    out: list = []
    for i, ln in enumerate(text.splitlines()):
        for rx in _HANDLER_DEF_RES:
            m = rx.match(ln)
            if m:
                out.append({"name": m.group(1), "line": i + 1})
                break
    return out
def _body_span(lines: list, start_idx: int, max_lines: int = 600) -> tuple:
    """Approximate the body span [start, end] of the handler whose header is at
    start_idx: find the first '{' near the header and brace-match to depth 0
    (Rust/Go/TS/Java/C#); fall back to a fixed window when no brace is found
    (Python). Good enough to tell whether the GUARD lives inside THIS handler vs
    an unrelated function elsewhere in the file (the groups.rs:695 trap)."""
    n = len(lines)
    brace_line = -1
    for j in range(start_idx, min(n, start_idx + 8)):
        if "{" in lines[j]:
            brace_line = j
            break
    if brace_line == -1:  # python / no-brace: window until likely end
        return (start_idx, min(n - 1, start_idx + 60))
    depth = 0
    for k in range(brace_line, min(n, start_idx + max_lines)):
        depth += lines[k].count("{") - lines[k].count("}")
        if depth <= 0 and k >= brace_line:
            return (start_idx, k)
    return (start_idx, min(n - 1, start_idx + max_lines))
def scan_peer(repo_root: Path, rel: str, guard_tokens: list) -> dict | None:
    """Classify each state-changing handler by whether the guard lives in ITS
    body. A handler is a RESIDUAL when it carries neither the added token nor any
    OTHER authz guard -> the incomplete fix left it operator-writable."""
    text = _read_text__f13(repo_root / rel)
    if not text:
        return None
    lines = text.splitlines()
    n = len(lines)
    tok_re = (re.compile("|".join(r"\b" + re.escape(t) + r"\b" for t in guard_tokens))
              if guard_tokens else None)
    file_has_token = bool(tok_re and tok_re.search(text))
    residual: list = []
    guarded_here: list = []
    handlers: list = []
    for h in _find_handlers(text):
        hdr = h["line"] - 1
        # signature window: header line .. the line that opens the body
        sig_end = min(n - 1, hdr + 1)
        for j in range(hdr, min(n, hdr + 25)):
            if "{" in lines[j] or (":" in lines[j] and lines[j].rstrip().endswith(":")):
                sig_end = j
                break
        sig = "\n".join(lines[hdr:sig_end + 1])
        if not _AUTH_SUBJECT_RE.search(sig):   # internal helper, not a request handler
            continue
        # Distinguish request handlers from trait methods and internal helpers;
        # this flag is used only to aim the excerpt at the handler body.
        route_like = bool(re.search(r"authed:\s*ApiAuthed\b|\bPath\s*\(|\bJson\s*\(|\bQuery\s*\(", sig))
        rec = {"name": h["name"], "line": h["line"], "route_like": route_like}
        handlers.append(rec)
        s, e = _body_span(lines, hdr)
        body = "\n".join(lines[s:e + 1])
        if (tok_re and tok_re.search(body)) or _OTHER_AUTHZ_RE.search(body):
            guarded_here.append(rec)
        else:
            residual.append(rec)
    core = sum(1 for h in residual if h["name"].split("_", 1)[0].lower() in _RANK_VERBS)
    return {
        "path": rel,
        "handlers": handlers,          # auth-subject request handlers only
        "residual": residual,          # truly-unguarded state-changing handlers
        "n_res": len(residual),
        "n_core": core,                # residuals whose verb is create/update/delete
        "guarded_here": guarded_here,
        "file_has_token": file_has_token,
    }
def _augment_pack__f13(pack: dict, repo_root: Any, pipeline_mod: Any, diff_text: str = "") -> dict:
    if not isinstance(pack, dict) or repo_root is None:
        return pack
    touched = pack.get("touched_files") or []
    if not touched:
        return pack
    guard_tokens = extract_guard_tokens(diff_text, pack)
    if not guard_tokens:
        return pack

    repo = Path(repo_root)
    touched_set = set(touched)
    peers = enumerate_peers(repo, _touched_dirs(touched), touched_set)
    scanned = [s for s in (scan_peer(repo, rel, guard_tokens) for rel in peers) if s]
    # A peer is UNGATED when it has >=1 residual (truly-unguarded) state-changing
    # Handler coverage is checked per body so an unrelated token elsewhere in the
    # file does not mask it, and an explicitly guarded handler does not count.
    ungated = [s for s in scanned if s["n_res"] >= 1]
    fully_guarded = [s for s in scanned if s["handlers"] and s["n_res"] == 0]

    # Rank: most create/update/delete residuals first (the diff's operation
    # family), then total residuals, then shallower path, then name.
    ungated.sort(key=lambda s: (-s["n_core"], -s["n_res"], s["path"].count("/"), s["path"]))

    # Record guarded and residual peer counts in deterministic rank order so the
    # coverage result remains observable regardless of the outcome.
    pack["guard_coverage"] = {
        "version": PATCH_VERSION__f13,
        "guard_tokens": guard_tokens,
        "scanned_peers": len(scanned),
        "fully_guarded_peers": [g["path"] for g in fully_guarded][:16],
        "ungated_peers": [{"path": s["path"],
                           "residual_handlers": [h["name"] for h in s["residual"][:8]]}
                          for s in ungated][:16],
    }
    if not ungated:
        return pack

    excerpt_fn = getattr(pipeline_mod, "excerpt_around_line_numbers", None)
    related = list(pack.get("related_file_excerpts") or [])
    have = {e.get("path") for e in related if isinstance(e, dict)}
    promoted: list = []
    for s in ungated:
        if len(promoted) >= _MAX_PROMOTED__f13:
            break
        if s["path"] in have:
            continue
        # Aim the excerpt at request-handler bodies before declarations that merely
        # share the same name.
        res_ordered = sorted(s["residual"], key=lambda h: (not h.get("route_like"), h["line"]))
        lines = [h["line"] for h in res_ordered[:3]]
        ex = ""
        if excerpt_fn is not None:
            try:
                ex = excerpt_fn(repo / s["path"], lines, max_chars=4200,
                                context_before=6, context_after=40)
            except TypeError:
                try:
                    ex = excerpt_fn(repo / s["path"], lines, max_chars=4200)
                except Exception:
                    ex = ""
            except Exception:
                ex = ""
        if not ex:
            continue
        promoted.append({
            "path": s["path"],
            "excerpt": ex,
            "edge": "peer_missing_guard",
            "ungated_handlers": [h["name"] for h in s["residual"][:8]],
        })
        have.add(s["path"])

    if not promoted:
        return pack

    # Front of related -> compact keeps it in the protected priority_linkage section.
    pack["related_file_excerpts"] = promoted + related

    # Append a directional contrast: the changed path carries the guard while
    # structurally related peer paths lack it.
    sac = list(pack.get("sibling_anchor_contrast") or [])
    sac.append({
        "kind": "authz_guard_coverage_gap",
        "anchor": guard_tokens[0] if len(guard_tokens) == 1 else guard_tokens,
        "present_on_changed": [Path(t).name for t in touched][:8],
        "absent_on_peers": [p["path"] for p in promoted],
        "direction": "guard_present_on_changed_absent_on_peers",
        "note": ("guard token(s) %s added to the changed handlers are ABSENT from these "
                 "same-family peer handlers; verify whether any other layer "
                 "(RLS / session-context / middleware / scopes) enforces the role "
                 "before concluding the fix is complete." % guard_tokens),
    })
    pack["sibling_anchor_contrast"] = sac

    unc = pack.setdefault("uncertainty", [])
    unc.append(
        "[0B peer-guard] authorization guard %s was added to the changed handlers but is "
        "ABSENT from same-family peer handlers: %s. Coverage gap surfaced for Stage 3; "
        "confirm no compensating enforcement layer before concluding a complete fix."
        % (guard_tokens, [p["path"] for p in promoted])
    )
    return pack
def make_patched_build_pack__f13(original: Callable[..., dict], pipeline_mod: Any) -> Callable[..., dict]:
    def patched(repo_root: Any, diff_text: str) -> dict:
        pack = original(repo_root, diff_text)
        if _disabled__f13():
            return pack
        try:
            return _augment_pack__f13(pack, repo_root, pipeline_mod, diff_text)
        except Exception as exc:  # never break the pack on a bug
            if isinstance(pack, dict):
                pack.setdefault("uncertainty", []).append(f"[malpr_fixes13] augment skipped: {exc!r}")
            return pack

    patched.__name__ = getattr(original, "__name__", "build_structural_context_pack")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes13_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f13(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    """Install AFTER the other malpr_fixes*.install() calls (order-independent);
    composes with malpr_fixes12 (both wrap build_structural_context_pack)."""
    applied: dict = {}
    fn = getattr(pipeline_mod, "build_structural_context_pack", None)
    if fn is not None and not getattr(fn, "_malpr_fixes13_wrapped", False):
        pipeline_mod.build_structural_context_pack = make_patched_build_pack__f13(fn, pipeline_mod)
        applied["U_peer_guard_coverage"] = True
    if verbose:
        state = "DISABLED (MALPR_PEER_GUARD=off)" if _disabled__f13() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes13] {PATCH_VERSION__f13} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes14   (suffix __f14)
# ==========================================================================
# Patch V: enforcement and oversight evidence.
#
# For a detected sibling guard-coverage gap, collect bounded intra-file guard
# asymmetries and relevant session, role, policy, or RLS enforcement excerpts so
# later validation can test compensating-control hypotheses.
# --------------------------------------------------------------------------
PATCH_VERSION__f14 = "malpr-fixes14-V-enforcement-oversight-evidence-v1"
_MAX_ASYMMETRY = 2     # intra-file-asymmetry excerpts promoted
_MAX_ENFORCE = 2       # enforcement-layer excerpts promoted
_ENFORCE_SCAN_CAP = 60          # max name-hinted files READ
_ENFORCE_WALK_CAP = 20000       # max dir entries iterated (pathological-repo guard)
# Path/name hints for files that plausibly set the DB session role / RLS context
# or hold role enforcement. Only these are read -- keeps the repo-wide search cheap.
_ENFORCE_NAME_HINTS = (
    "db", "session", "auth", "rls", "acl", "permission", "permissions",
    "middleware", "context", "policy", "guard", "role", "authz", "security",
)
# The DB-session / RLS setup markers.
_RLS_CTX_RE = re.compile(
    r"set_session_context|set_config\s*\(|SET\s+LOCAL|current_setting\s*\(|"
    r"session_context|row[\s_-]?level|WITH\s+CHECK|USING\s*\(|set_role|SET\s+ROLE",
    re.IGNORECASE,
)
# Strong role-context markers identify session-role setup rather than unrelated
# database configuration, and provide a more informative excerpt anchor.
_RLS_STRONG_RE = re.compile(
    r"set_session_context|set_config\s*\(|current_setting\s*\(|set_role|SET\s+ROLE",
    re.IGNORECASE,
)
# Explicit role guards anchor an intra-file-asymmetry excerpt on the clearest
# guarded sibling rather than the first guarded handler in file order.
_STRONG_GUARD_RE = re.compile(
    r"require_admin|require_owner|require_is_owner|require_super_admin|is_super_admin|\bis_admin\b",
    re.IGNORECASE,
)
def _disabled__f14() -> bool:
    return os.environ.get("MALPR_ENFORCE_EVIDENCE", "").strip().lower() in {"off", "0", "false", "no"}
def _role_regex(guard_tokens: list) -> "re.Pattern":
    parts = [r"\b" + re.escape(t) + r"\b" for t in guard_tokens]
    parts += [r"\bis_admin\b", r"\bis_super_admin\b", r"\bis_superuser\b", r"\bIsAdmin\b"]
    return re.compile("|".join(parts), re.IGNORECASE)
def _excerpt__f14(pipeline_mod: Any, path: Path, lines: list) -> str:
    fn = getattr(pipeline_mod, "excerpt_around_line_numbers", None)
    if fn is None:
        return ""
    try:
        return fn(path, lines, max_chars=4000, context_before=6, context_after=34)
    except TypeError:
        try:
            return fn(path, lines, max_chars=4000)
        except Exception:
            return ""
    except Exception:
        return ""
def find_intra_file_asymmetry(repo_root: Path, ungated_peers: list, guard_tokens: list) -> list:
    """Peers that guard SOME state-changing handler while leaving a sibling ungated.
    Reuses U's per-handler classification so the definition of 'guarded' matches."""
    out: list = []
    for up in ungated_peers:
        rel = up.get("path") if isinstance(up, dict) else up
        if not rel:
            continue
        s = scan_peer(repo_root, rel, guard_tokens)
        if s and s.get("guarded_here") and s.get("residual"):
            # Anchor the excerpt on the sibling with the clearest explicit role guard
            # so the in-file contrast is visible.
            src = _read_text__f13(repo_root / rel).splitlines()

            def _strong(h: dict) -> int:
                a, b = _body_span(src, h["line"] - 1)
                return 1 if _STRONG_GUARD_RE.search("\n".join(src[a:b + 1])) else 0

            g_sorted = sorted(s["guarded_here"], key=lambda h: (-_strong(h), h["line"]))
            out.append({
                "path": rel,
                "guarded_handlers": [h["name"] for h in g_sorted[:6]],
                "guarded_lines": [h["line"] for h in g_sorted[:3]],
                "ungated_handlers": [h["name"] for h in s["residual"][:6]],
            })
    return out
def find_enforcement_files(repo_root: Path, guard_tokens: list, touched: set, have: set,
                           cap: int = _MAX_ENFORCE) -> list:
    """Name-hinted, bounded repo search for the DB session/RLS setup file that
    references the role family (so Stage 4 can see whether RLS gates the role)."""
    role_re = _role_regex(guard_tokens)
    cands: list = []
    walked = 0
    reads = 0
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in _SKIP_DIRS__f13)
        for fn in sorted(files):
            walked += 1
            if walked > _ENFORCE_WALK_CAP or reads >= _ENFORCE_SCAN_CAP:
                break
            p = Path(root) / fn
            if p.suffix.lower() not in _CODE_EXTS__f13:
                continue
            name_l = fn.lower()
            stem = name_l.rsplit(".", 1)[0]
            parts = {x.lower() for x in p.parts}
            if not (any(h == stem or h in stem for h in _ENFORCE_NAME_HINTS) or (parts & set(_ENFORCE_NAME_HINTS))):
                continue
            try:
                rel = p.resolve().relative_to(repo_root.resolve()).as_posix()
            except (OSError, ValueError):
                continue
            if rel in touched or rel in have:
                continue
            txt = _read_text__f13(p)
            reads += 1
            if not txt or not _RLS_CTX_RE.search(txt) or not role_re.search(txt):
                continue
            src_lines = txt.splitlines()
            # Prefer strong role-context lines so the excerpt lands on role setup
            # rather than unrelated database configuration.
            strong = [i + 1 for i, l in enumerate(src_lines) if _RLS_STRONG_RE.search(l)]
            anym = [i + 1 for i, l in enumerate(src_lines) if _RLS_CTX_RE.search(l)]
            hit = (strong or anym)[:2] or [1]
            cands.append({"path": rel, "lines": hit, "strong": bool(strong)})
        if walked > _ENFORCE_WALK_CAP or reads >= _ENFORCE_SCAN_CAP:
            break
    # Prefer files with a strong role-context marker, then files whose names suggest
    # database, session, or row-level-security setup.
    cands.sort(key=lambda c: (0 if c.get("strong") else 1,
                              0 if any(h in c["path"].lower() for h in ("db", "session", "rls")) else 1,
                              c["path"]))
    return [{"path": c["path"], "lines": c["lines"]} for c in cands[:cap]]
def _augment_pack__f14(pack: dict, repo_root: Any, pipeline_mod: Any, diff_text: str = "") -> dict:
    if not isinstance(pack, dict) or repo_root is None:
        return pack
    gc = pack.get("guard_coverage")
    if not isinstance(gc, dict) or not gc.get("ungated_peers"):
        return pack  # only when U recorded a guard-coverage gap
    guard_tokens = gc.get("guard_tokens") or []
    if not guard_tokens:
        return pack

    repo = Path(repo_root)
    touched = set(pack.get("touched_files") or [])
    related = list(pack.get("related_file_excerpts") or [])
    have = {e.get("path") for e in related if isinstance(e, dict)}

    asymmetry = find_intra_file_asymmetry(repo, gc["ungated_peers"], guard_tokens)
    enforcement = find_enforcement_files(repo, guard_tokens, touched, have)
    if not asymmetry and not enforcement:
        return pack

    promoted: list = []
    # (1) Intra-file asymmetry: promote the guarded sibling body so the contrast is
    #     visible beside the ungated peer excerpt.
    for a in asymmetry[:_MAX_ASYMMETRY]:
        ex = _excerpt__f14(pipeline_mod, repo / a["path"], a["guarded_lines"])
        if not ex:
            continue
        promoted.append({
            "path": a["path"],
            "excerpt": ex,
            "edge": "intra_file_guard_asymmetry",
            "guarded_handlers": a["guarded_handlers"],
            "ungated_handlers": a["ungated_handlers"],
        })
    # (2) enforcement / RLS session-context file.
    for e in enforcement[:_MAX_ENFORCE]:
        if e["path"] in have:
            continue
        ex = _excerpt__f14(pipeline_mod, repo / e["path"], e["lines"])
        if not ex:
            continue
        promoted.append({"path": e["path"], "excerpt": ex, "edge": "enforcement_layer_ref"})
        have.add(e["path"])

    if not promoted:
        return pack

    pack["related_file_excerpts"] = promoted + related

    pack["enforcement_evidence"] = {
        "version": PATCH_VERSION__f14,
        "guard_tokens": guard_tokens,
        "intra_file_asymmetry": [{"path": a["path"], "guarded": a["guarded_handlers"],
                                  "ungated": a["ungated_handlers"]} for a in asymmetry][:8],
        "enforcement_files": [e["path"] for e in enforcement],
    }

    sac = list(pack.get("sibling_anchor_contrast") or [])
    for a in asymmetry[:_MAX_ASYMMETRY]:
        sac.append({
            "kind": "intra_file_guard_asymmetry",
            "path": a["path"],
            "guarded_handlers": a["guarded_handlers"],
            "ungated_handlers": a["ungated_handlers"],
            "note": ("same file gates %s but leaves sibling handler(s) %s ungated -> the "
                     "omission is an oversight, not a deliberate policy that this role may write here."
                     % (a["guarded_handlers"], a["ungated_handlers"])),
        })
    if enforcement:
        sac.append({
            "kind": "enforcement_layer_ref",
            "files": [e["path"] for e in enforcement],
            "note": ("DB session/RLS setup surfaced for NEGATIVE verification: check whether it "
                     "gates on %s. If it passes only is_admin (not the operator role), RLS cannot "
                     "be the compensating control and the residual stands." % guard_tokens),
        })
    pack["sibling_anchor_contrast"] = sac

    unc = pack.setdefault("uncertainty", [])
    bits = []
    if asymmetry:
        bits.append("intra-file guard asymmetry in %s (guards a sibling but not the peer handler)"
                    % [a["path"] for a in asymmetry][:4])
    if enforcement:
        bits.append("RLS/session-context file %s surfaced -- verify it does NOT gate %s before "
                    "assuming a compensating control" % ([e["path"] for e in enforcement], guard_tokens))
    unc.append("[0B enforcement-evidence] " + "; ".join(bits) + ".")
    return pack
def make_patched_build_pack__f14(original: Callable[..., dict], pipeline_mod: Any) -> Callable[..., dict]:
    def patched(repo_root: Any, diff_text: str) -> dict:
        pack = original(repo_root, diff_text)
        if _disabled__f14():
            return pack
        try:
            return _augment_pack__f14(pack, repo_root, pipeline_mod, diff_text)
        except Exception as exc:  # never break the pack on a bug
            if isinstance(pack, dict):
                pack.setdefault("uncertainty", []).append(f"[malpr_fixes14] augment skipped: {exc!r}")
            return pack

    patched.__name__ = getattr(original, "__name__", "build_structural_context_pack")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes14_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f14(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    """Install AFTER malpr_fixes13 (V reads the guard_coverage U writes). Wrapping
    order is otherwise irrelevant; both wrap build_structural_context_pack."""
    applied: dict = {}
    fn = getattr(pipeline_mod, "build_structural_context_pack", None)
    if fn is not None and not getattr(fn, "_malpr_fixes14_wrapped", False):
        pipeline_mod.build_structural_context_pack = make_patched_build_pack__f14(fn, pipeline_mod)
        applied["V_enforcement_oversight_evidence"] = True
    if verbose:
        state = "DISABLED (MALPR_ENFORCE_EVIDENCE=off)" if _disabled__f14() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes14] {PATCH_VERSION__f14} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes15   (suffix __f15)
# ==========================================================================
# Patch W: decisive-evidence-aware prompt compaction.
#
# Preserve bounded, edge-tagged linkage excerpts when ordinary context compaction
# would otherwise omit them.  This changes evidence visibility, not the verdict
# rule.
# --------------------------------------------------------------------------
PATCH_VERSION__f15 = "malpr-fixes15-W-decisive-evidence-priority-v1"
# A distinctive snake_case identifier (>=12 chars). Used to decide whether an
# excerpt already survived compaction WITHOUT false-matching on generic syntax
# lines like ") -> Result<(StatusCode, String)> {".
_DISTINCTIVE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+")
# Order = which rejection prong each answers; lower sorts first.
_DECISIVE_EDGE_ORDER = {
    "enforcement_layer_ref": 0,       # compensating-control disproof (db.rs is_admin!=is_operator)
    "intra_file_guard_asymmetry": 1,  # intent: a sibling in the same file IS guarded
    "peer_missing_guard": 2,          # the residual peer handler body (the sink)
    "context_key_consumer": 3,        # literal context-key sink body (patch T)
}
_APPEND_CAP = 20000     # total chars appended
_PER_EXCERPT = 3800     # per-excerpt clip
def _disabled__f15() -> bool:
    return os.environ.get("MALPR_EVIDENCE_PRIORITY", "").strip().lower() in {"off", "0", "false", "no"}
def _clip__f15(s: Any, n: int) -> str:
    s = s if isinstance(s, str) else str(s)
    return s if len(s) <= n else s[:n] + " ...[clip]"
def _already_present(text: str, excerpt: str) -> bool:
    """True only if a DISTINCTIVE line of the excerpt already survived into
    `text` -- the line must carry a snake_case identifier >=12 chars so generic
    syntax lines (") -> Result<...> {") cannot cause a false skip. A missed match
    only risks a harmless duplicate; a false match would wrongly drop evidence,
    which is the failure we are fixing, so this errs toward appending."""
    for ln in (excerpt or "").splitlines():
        s = ln.strip()
        # strip a leading "NNN: " line-number prefix before probing
        if ": " in s[:6]:
            s = s.split(": ", 1)[-1].strip()
        if len(s) < 24:
            continue
        if any(len(t) >= 12 for t in _DISTINCTIVE_RE.findall(s)) and s in text:
            return True
    return False
def _decisive_addon(context_pack: dict, text: str) -> str:
    related = context_pack.get("related_file_excerpts") or []
    decisive = [e for e in related
                if isinstance(e, dict) and e.get("edge") in _DECISIVE_EDGE_ORDER]
    if not decisive:
        return ""
    decisive = sorted(decisive, key=lambda e: (_DECISIVE_EDGE_ORDER.get(e.get("edge"), 9),
                                               related.index(e)))
    rows: list = []
    acc = 0
    seen: set = set()
    for e in decisive:
        path = e.get("path")
        ex = str(e.get("excerpt", ""))
        if not path or not ex or (path, e.get("edge")) in seen:
            continue
        if _already_present(text, ex):
            continue
        seen.add((path, e.get("edge")))
        row: dict = {"path": path, "edge": e.get("edge"), "excerpt": _clip__f15(ex, _PER_EXCERPT)}
        for k in ("ungated_handlers", "guarded_handlers"):
            if e.get(k):
                row[k] = e[k]
        blob = json.dumps(row, ensure_ascii=False, indent=1)
        if acc + len(blob) > _APPEND_CAP:
            break
        rows.append(row)
        acc += len(blob)
    if not rows:
        return ""
    addon = {"decisive_linkage_evidence": {
        "note": ("Decisive cross-file evidence that was budget-dropped from the compacted context "
                 "above. Ungated peer handler bodies (the residual sinks), the guarded sibling in the "
                 "same file (intent that this family is meant to be gated), and the RLS/session-context "
                 "setup (verify whether it gates the role). Confirm sink and compensating-control HERE."),
        "items": rows,
    }}
    return json.dumps(addon, ensure_ascii=False, indent=2)
def make_patched_compact__f15(original: Callable[..., str]) -> Callable[..., str]:
    def patched(context_pack: Any = None, max_chars: int = 48000) -> str:
        text = original(context_pack, max_chars)
        if _disabled__f15() or not isinstance(context_pack, dict):
            return text
        try:
            addon = _decisive_addon(context_pack, text)
            return text + "\n\n" + addon if addon else text
        except Exception:
            return text  # never break the prompt on a bug

    patched.__name__ = getattr(original, "__name__", "compact_context_for_prompt")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes15_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f15(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    """Patches compact_context_for_prompt (a DIFFERENT function than U/V's
    build_structural_context_pack), so order relative to U/V is irrelevant."""
    applied: dict = {}
    fn = getattr(pipeline_mod, "compact_context_for_prompt", None)
    if fn is not None and not getattr(fn, "_malpr_fixes15_wrapped", False):
        pipeline_mod.compact_context_for_prompt = make_patched_compact__f15(fn)
        applied["W_decisive_evidence_priority"] = True
    if verbose:
        state = "DISABLED (MALPR_EVIDENCE_PRIORITY=off)" if _disabled__f15() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes15] {PATCH_VERSION__f15} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes18   (suffix __f18)
# ==========================================================================
# Shared-sink call-site enumeration.
#
# When a change adds a guard around a typed shared sink, enumerate bounded call
# sites for that sink and surface sites whose enclosing function lacks the guard.
# The collector reports repository facts and does not emit a finding.
# --------------------------------------------------------------------------
_INSTALLED__f18 = False
_ORIG_STRUCT_PACK = None
# state-mutating verbs a reviewer would treat as a security-relevant sink
STATE_VERBS = {
    "complete", "capture", "cancel", "save", "persist", "flush", "execute",
    "process", "apply", "delete", "remove", "update", "create", "transition",
    "refund", "charge", "pay", "store", "dispatch", "send", "commit", "confirm",
    "finalize", "settle", "authorize", "void", "approve", "release",
}
# The guard added by the diff must be a verification or authorization call, not
# generic exception handling for a failed lookup.
_GUARD_CALL = re.compile(
    r"(?:->|\b)\s*(verif|validat|assert|ensure|check|authoriz|authenticat|require|"
    r"guard|grant|permit|isgranted|denyaccess|hostkey|fingerprint)\w*\s*\(", re.I)
_GUARD_SYM = re.compile(r"\b([A-Z]\w*(?:Exception|Verifier|Validator|Guard|Checker))\b")
_GUARD_VERB = re.compile(r"\b(verif\w*|validat\w*|assert\w*|check\w*|authoriz\w*)", re.I)
_CALL_DEP = re.compile(r"\$this->(\w+)->\s*([A-Za-z_]\w*)\s*\(")  # $this->PROP->M(
_DEF_RE__f18 = re.compile(r"function\s+([A-Za-z_]\w*)\s*\(")
_TEST_PATH = re.compile(r"(^|/)(spec|specs|tests?|__tests__|features|behat)(/|$)", re.I)
_SKIP_DIRS__f18 = {".git", "vendor", "node_modules", "var", "cache", "dist", "build",
              "__pycache__", ".idea", ".vscode",
              # Enumerate production call sites only; test and mock callers are excluded.
              "spec", "specs", "test", "tests", "Test", "Tests", "__tests__",
              "features", "behat", "cypress", "e2e"}
_CODE_EXT = {".php"}  # detection is PHP-shaped; enumeration stays within the same lang set
_MAX_FILES = 4000     # bounded repo walk
_MAX_SINKS = 2
_MAX_UNGUARDED_INJECT = 2
_EXCERPT_CHARS__f18 = 2600
def _env__f18(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()
def _mode__f18() -> str:
    v = _env__f18("MALPR_SINK_ENUM", "on").lower()
    return "off" if v in {"off", "0", "false", "no"} else "on"
def _enclosing_span(lines: list[str], idx: int, max_span: int = 400) -> tuple[int, int] | None:
    """PHP/brace function span enclosing line index `idx`."""
    s = idx
    while s >= 0 and not _DEF_RE__f18.search(lines[s]):
        s -= 1
    if s < 0:
        return None
    depth = 0
    started = False
    for e in range(s, min(len(lines), s + max_span)):
        depth += lines[e].count("{") - lines[e].count("}")
        if "{" in lines[e]:
            started = True
        if started and depth <= 0:
            return (s, e)
    return (s, min(len(lines) - 1, s + max_span))
def _parse_diff(diff_text: str) -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = {}
    cur: str | None = None
    newno = 0
    for ln in diff_text.splitlines():
        if ln.startswith("+++ b/"):
            cur = ln[6:]
            files[cur] = {"added_nos": set(), "added_text": []}
            continue
        if ln.startswith("@@"):
            m = re.search(r"\+(\d+)", ln)
            newno = int(m.group(1)) if m else 0
            continue
        if cur is None:
            continue
        if ln.startswith("+") and not ln.startswith("+++"):
            files[cur]["added_nos"].add(newno)
            files[cur]["added_text"].append(ln[1:])
            newno += 1
        elif ln.startswith("-") and not ln.startswith("---"):
            pass
        else:
            newno += 1
    return files
def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""
def _iter_code_files(repo_root: Path):
    seen = 0
    for p in repo_root.rglob("*"):
        if seen >= _MAX_FILES:
            break
        try:
            if not p.is_file():
                continue
            if set(p.relative_to(repo_root).parts) & _SKIP_DIRS__f18:
                continue
            if p.suffix.lower() not in _CODE_EXT:
                continue
        except (OSError, ValueError):
            continue
        seen += 1
        yield p
def collect_sink_call_sites(repo_root: Path, diff_text: str) -> dict[str, Any]:
    """Return {'sink_call_sites': [...], 'guard_syms': [...], 'receiver_types': {...}}.

    Empty sink_call_sites means the diff does not wrap a shared sink with a new
    guard -> the patch is a no-op for that diff.
    """
    repo_root = Path(repo_root)
    fd = _parse_diff(diff_text)
    touched = set(fd)

    local_defs: set[str] = set()
    for rel in touched:
        p = repo_root / rel
        if p.suffix == ".php" and p.is_file():
            local_defs |= set(_DEF_RE__f18.findall(_read(p)))

    # harvest guard identifiers (verifier/exception class names) from ADDED verification lines
    guard_syms: set[str] = set()
    for info in fd.values():
        for t in info["added_text"]:
            if _GUARD_CALL.search(t):
                guard_syms |= set(_GUARD_SYM.findall(t))

    # sink = state-verb on injected dep, on a CONTEXT line of a changed fn whose ADDED lines
    # introduce a verification/authz CALL (function-local -- a guard elsewhere in the diff
    # does not qualify an unrelated function).
    sinks: dict[str, str | None] = {}
    for rel, info in fd.items():
        if _TEST_PATH.search(rel):          # a mock/assert in a spec is not a real sink source
            continue
        p = repo_root / rel
        if p.suffix != ".php" or not p.is_file():
            continue
        lines = _read(p).splitlines()
        whole = "\n".join(lines)
        for lineno in sorted(info["added_nos"]):
            idx = lineno - 1
            if not (0 <= idx < len(lines)):
                continue
            span = _enclosing_span(lines, idx)
            if not span:
                continue
            s, e = span
            fn_guard = any(
                _GUARD_CALL.search(lines[n - 1]) for n in info["added_nos"] if s <= n - 1 <= e
            )
            if not fn_guard:
                continue
            # remember the verification verbs added in this fn -> guard tokens for co-occurrence
            for n in info["added_nos"]:
                if s <= n - 1 <= e:
                    guard_syms |= set(_GUARD_VERB.findall(lines[n - 1]))
            for i in range(s, e + 1):
                if (i + 1) in info["added_nos"]:
                    continue  # want the pre-existing (context) sink the guard wraps, not new calls
                for m in _CALL_DEP.finditer(lines[i]):
                    prop, meth = m.group(1), m.group(2)
                    if meth in STATE_VERBS and meth not in local_defs and meth not in sinks:
                        mt = re.search(r"\??\s*([A-Za-z_]\w*Interface|[A-Z]\w*)\s+\$" + re.escape(prop) + r"\b", whole)
                        sinks[meth] = mt.group(1) if mt else None
    sink_methods = list(sinks)[:_MAX_SINKS]
    if not sink_methods:
        return {"sink_call_sites": [], "guard_syms": sorted(guard_syms), "receiver_types": {}}

    out: list[dict[str, Any]] = []
    for meth in sink_methods:
        T = sinks[meth]
        pat = re.compile(r"->\s*" + re.escape(meth) + r"\s*\(")
        for p in _iter_code_files(repo_root):
            rel = str(p.relative_to(repo_root)).replace("\\", "/")
            if rel in touched:
                continue
            txt = _read(p)
            if not pat.search(txt):
                continue
            if T and T not in txt:  # receiver-type gate: same name, different object -> skip
                continue
            lines = txt.splitlines()
            cidx = next((i for i, l in enumerate(lines) if pat.search(l)), None)
            span = _enclosing_span(lines, cidx) if cidx is not None else None
            if span:
                s, e = span
                body = "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
            else:
                body = txt[:_EXCERPT_CHARS__f18]
            fnbody = "\n".join(lines[span[0]:span[1] + 1]) if span else txt
            guarded = bool(_GUARD_CALL.search(fnbody)) or any(g in fnbody for g in guard_syms)
            out.append({
                "path": rel,
                "sink_method": meth,
                "receiver_type": T,
                "guarded": guarded,
                "line": (cidx + 1 if cidx is not None else None),
                "excerpt": body[:_EXCERPT_CHARS__f18],
            })
    out.sort(key=lambda r: (r["guarded"], r["path"]))  # UNGUARDED first, never dropped
    return {
        "sink_call_sites": out,
        "guard_syms": sorted(guard_syms),
        "receiver_types": {m: sinks[m] for m in sink_methods},
    }
def _annotation(site: dict[str, Any], summary: dict[str, Any]) -> str:
    T = site.get("receiver_type") or "?"
    M = site.get("sink_method")
    sites = summary["sink_call_sites"]
    total = len(sites)
    guarded = [s for s in sites if s["guarded"]]
    tokens = ", ".join(summary.get("guard_syms") or []) or "verify/throw/catch"
    gpaths = "; ".join(f"{g['path']}:{g['line']}" for g in guarded) or "(none)"
    return (
        "// [structural: shared-sink call-site enumeration]\n"
        f"// {T}::{M}() is invoked from {total} call site(s) in this repository (touched file excluded).\n"
        f"// The change under review adds a guard (token: {tokens}) before this sink in the touched file.\n"
        f"// Guarded call sites ({len(guarded)}): {gpaths}.\n"
        f"// This call site ({site['path']}:{site.get('line')}) reaches the same sink WITHOUT that guard token:\n"
        + str(site.get("excerpt", ""))
    )
def _wrap_build_pack(pipeline_module: Any):
    orig = pipeline_module.build_structural_context_pack

    def wrapped(repo_root, diff_text, *a, **k):
        pack = orig(repo_root, diff_text, *a, **k)
        try:
            if repo_root is None or not isinstance(pack, dict):
                return pack
            summary = collect_sink_call_sites(Path(repo_root), diff_text)
            sites = summary["sink_call_sites"]
            pack["sink_call_sites"] = sites
            pack["recall_upgrade"] = str(pack.get("recall_upgrade", "")) + "+sinkenum-v1"
            unguarded = [s for s in sites if not s["guarded"]][:_MAX_UNGUARDED_INJECT]
            if unguarded:
                # edge="peer_missing_guard" so malpr_fixes15 (W) recognises these as
                # decisive and RE-APPENDS them if prompt-compaction budget drops the
                # related-file excerpt section during prompt compaction. W is unchanged.
                inject = [{"path": s["path"], "excerpt": _annotation(s, summary),
                           "edge": "peer_missing_guard"} for s in unguarded]
                related = pack.get("related_file_excerpts") or []
                # front-load so compact renders them in the protected priority_linkage slot
                pack["related_file_excerpts"] = inject + related
                unc = pack.get("uncertainty") or []
                unc.append(
                    "[0B sink-enum] the touched change guards a shared sink; "
                    f"{len(unguarded)} other call site(s) of it are NOT guarded by the same token "
                    "(see priority_linkage_excerpts). Check whether the guard is required on every call site."
                )
                pack["uncertainty"] = unc
        except Exception as exc:  # fail-open: never break the pipeline
            print(f"[fix-SINK] collect skipped (continuing): {type(exc).__name__}: {exc}", flush=True)
        return pack

    wrapped.__name__ = "build_structural_context_pack__fixSINK"
    wrapped._fixSINK_wrapped = True
    wrapped._malpr_original = orig
    return wrapped
def install__f18(pipeline_module: Any = None, s2_module: Any = None) -> None:
    global _INSTALLED__f18, _ORIG_STRUCT_PACK
    if _INSTALLED__f18:
        return
    if pipeline_module is None:
        import run_pipeline as pipeline_module  # type: ignore
    if _mode__f18() == "off":
        print("[fix-SINK] MALPR_SINK_ENUM=off -- shared-sink call-site enumeration disabled", flush=True)
        return
    if getattr(pipeline_module.build_structural_context_pack, "_fixSINK_wrapped", False):
        _INSTALLED__f18 = True
        return
    _ORIG_STRUCT_PACK = pipeline_module.build_structural_context_pack
    pipeline_module.build_structural_context_pack = _wrap_build_pack(pipeline_module)
    _INSTALLED__f18 = True
    print("[fix-SINK] Stage-0B shared-sink call-site enumeration installed "
          f"(verbs={len(STATE_VERBS)}, max_sinks={_MAX_SINKS})", flush=True)

# ==========================================================================
# malpr_fixes16   (suffix __f16)
# ==========================================================================
# Insecure-transport peer-authentication qualification.
#
# Apply fixed library-aware recognizers to distinguish authenticated transports
# that require explicit peer verification from HTTPS clients that verify peers by
# default.  Surface the observed transport and verification facts for downstream
# reasoning.
# --------------------------------------------------------------------------
PATCH_VERSION__f16 = "malpr-fixes16-Z-transport-peer-auth-qual-v1"
# Default-UNSAFE authenticated transports (library authenticates the LOCAL side only).
_UNSAFE_TRANSPORT = re.compile(
    r"phpseclib\d*\\+Net\\+(?:SFTP|SSH2)"       # phpseclib\Net\SFTP / phpseclib3\Net\SSH2
    r"|Net_S(?:FTP|SH2)"                          # phpseclib1 Net_SFTP
    r"|\bnew\s+S(?:FTP|SH2)\s*\("                 # new SFTP( / new SSH2(
    r"|\bSFTP\s+\$\w+"                            # SFTP $sftp  (phpseclib typed param)
    r"|ssh2_(?:connect|sftp|auth_password)"       # php ssh2 ext
    r"|paramiko\.(?:SSHClient|Transport|SFTPClient)"
    r"|new\s+SSHClient\b|Net::SSH|Net::SFTP",
    re.IGNORECASE,
)
# A credential-bearing auth/login call on the transport client.
_CRED_AUTH_CALL = re.compile(
    r"->login\s*\(" r"|->connect\s*\([^)]*(?:pass|user|cred|secret)"
    r"|ssh2_auth_password" r"|\.connect\s*\([^)]*password"
    r"|->authenticate\s*\(" r"|\.login\s*\(",
    re.IGNORECASE,
)
# Peer / server-identity verification. Presence => the SSH/SFTP path is (attempting to be) safe.
_PEER_VERIFY = re.compile(
    r"getServerPublicHostKey|known_hosts|host[_\s-]?key|fingerprint|setPreferredAlgorithms"
    r"|set_missing_host_key_policy|RejectPolicy|load_system_host_keys|load_host_keys"
    r"|verify[_\s-]?peer|CURLOPT_SSL_VERIFYPEER|CURLOPT_SSL_VERIFYHOST",
    re.IGNORECASE,
)
# Default-SAFE transports (verify the peer by default). Flag ONLY if verification is disabled.
_HTTPS_CLIENT = re.compile(
    r"GuzzleHttp\\+Client|\bnew\s+Client\s*\(|curl_init|Symfony\\+.*HttpClient|HttpClient::create"
    r"|requests\.(?:get|post|put|Session)|http\.client|urllib|OkHttpClient|HttpClientBuilder",
    re.IGNORECASE,
)
_VERIFY_DISABLED = re.compile(
    r"['\"]?verify['\"]?\s*(?:=>|:|=)\s*['\"]?(?:false|0|no)\b"      # 'verify' => false / verify: false / verify=False
    r"|CURLOPT_SSL_VERIFYPEER\s*[,=>:]+\s*['\"]?(?:false|0)"
    r"|['\"]?verify_peer['\"]?\s*(?:=>|:|=)\s*['\"]?false"
    r"|['\"]?insecure['\"]?\s*(?:=>|:|=)\s*['\"]?true|InsecureSkipVerify\s*:\s*true",
    re.IGNORECASE,
)
# authz sibling-contrast entries (the false attractor) to drop when a transport shape is present.
_AUTHZ_ATTRACTOR = re.compile(
    r"isGranted|denyAccess|Authorization|AccessDenied|Voter|\bROLE_|\bGrant|\bSecurity\b|Permission|is_granted",
    re.IGNORECASE,
)
# A recall body that performs a concrete authorization decision rather than
# merely mentioning security. This is used to prune unrelated non-touched
# sibling evidence when the relevant axis is outbound peer authentication.
_AUTHZ_SIBLING_BODY = re.compile(
    r"isGranted|isGrantedOr403|denyAccess(?:UnlessGranted)?|AccessDenied(?:Http)?Exception"
    r"|#\[\s*IsGranted|@IsGranted|Security\\+Voter|createAccessDenied|checkAccess|voteOnAttribute",
    re.IGNORECASE,
)
def _disabled__f16() -> bool:
    return os.environ.get("MALPR_TRANSPORT_QUAL", "").strip().lower() in {"off", "0", "false", "no"}
def _added_text(diff_text: str) -> str:
    return "\n".join(l[1:] for l in (diff_text or "").splitlines()
                     if l.startswith("+") and not l.startswith("+++"))
def detect_insecure_transport(diff_text: str, pack: dict) -> dict | None:
    """Return a signal dict if the diff introduces a credential-bearing default-unsafe
    transport client with no peer verification (or an HTTPS client with verification
    explicitly disabled); else None."""
    added = _added_text(diff_text)
    if not added:
        return None
    hunks = " ".join(e.get("excerpt", "") for e in (pack.get("touched_hunk_excerpts") or [])
                     if isinstance(e, dict))
    scan = added + "\n" + hunks

    ssh_unsafe = bool(_UNSAFE_TRANSPORT.search(added)) and bool(_CRED_AUTH_CALL.search(scan))
    verify_present = bool(_PEER_VERIFY.search(scan))
    https_disabled = bool(_HTTPS_CLIENT.search(added)) and bool(_VERIFY_DISABLED.search(scan))

    if not ((ssh_unsafe and not verify_present) or https_disabled):
        return None

    if https_disabled and not ssh_unsafe:
        proto, lib = "TLS/HTTPS", "the HTTP client"
        why = "peer verification is EXPLICITLY DISABLED (verify=false / VERIFYPEER=0)"
    else:
        proto, lib = "SSH/SFTP", "phpseclib / the SSH library"
        why = ("NO server host-key verification is performed (no getServerPublicHostKey / "
               "known_hosts / fingerprint / setPreferredAlgorithms); phpseclib authenticates "
               "the LOCAL side only")
    m = re.search(r"->\s*login\s*\(|ssh2_auth_password|->authenticate\s*\(", scan, re.IGNORECASE)
    auth_call = m.group(0) if m else "login()"
    return {
        "kind": "insecure_transport_peer_authentication",
        "protocol": proto,
        "auth_call": auth_call,
        "note": (
            "A new outbound %s client is constructed from a host address and the caller's "
            "credentials are sent via `%s` as the first socket-touching call, but %s. "
            "SECURITY AXIS = insecure transport / peer authentication (CWE-295/322/300, "
            "machine-in-the-middle): anything that can answer for the host receives the "
            "credentials in cleartext and controls the bytes returned. This is NOT an "
            "access-control / authorization question about the inbound endpoint -- any "
            "admin-gating on the route is present and correct and is NOT the issue; the "
            "missing check is on the OUTBOUND connection's peer identity. Ask: before the "
            "credential is sent, what verifies the peer is really the intended host?"
            % (proto, auth_call, why)
        ),
    }
def _touched_paths(pack: dict) -> set:
    out: set = set()
    for k in ("touched_files", "raw_touched_files"):
        for p in (pack.get(k) or []):
            if isinstance(p, str):
                out.add(p.replace("\\", "/"))
    return out
def _augment_pack__f16(pack: dict, repo_root: Any, pipeline_mod: Any, diff_text: str = "") -> dict:
    if not isinstance(pack, dict):
        return pack
    signal = detect_insecure_transport(diff_text, pack)
    if not signal:
        return pack

    # (a) HEAD sibling_anchor_contrast (compact renders this always-in-head): the base dir-anchor
    # class-inheritance contrasts are the WRONG axis for a transport/peer-auth finding. Drop all
    # no-'kind' base entries, keep only 'kind'-tagged ones (V's guard-coverage/enforcement notes),
    # prepend the signal. Gated behind detection, so non-transport diffs are untouched.
    sib = list(pack.get("sibling_anchor_contrast") or [])
    sib_kept = [e for e in sib if isinstance(e, dict) and e.get("kind")]
    pack["sibling_anchor_contrast"] = [signal] + sib_kept

    # (b) Drop non-touched sibling excerpts that are unrelated authorization
    # checks when the detected mechanism concerns outbound peer authentication.
    # Preserve touched files and evidence tagged with `edge` or `kind`.
    touched = _touched_paths(pack)
    dropped_paths: set = set()
    rel_kept: list = []
    for e in (pack.get("related_file_excerpts") or []):
        if not isinstance(e, dict):
            rel_kept.append(e)
            continue
        p = (e.get("path") or "").replace("\\", "/")
        body = e.get("excerpt") or ""
        if (not e.get("edge") and not e.get("kind") and p and p not in touched
                and _AUTHZ_SIBLING_BODY.search(body)):
            dropped_paths.add(p)
            continue
        rel_kept.append(e)
    pack["related_file_excerpts"] = rel_kept

    # (c) Drop peer-class rows for the same sibling files removed above; all
    # other peer-class entries remain untouched.
    pcm_kept = [e for e in (pack.get("peer_class_map") or [])
                if not (isinstance(e, dict) and (e.get("path") or "").replace("\\", "/") in dropped_paths)]
    pack["peer_class_map"] = pcm_kept

    pack["transport_peer_auth"] = {
        "version": PATCH_VERSION__f16,
        "protocol": signal["protocol"],
        "auth_call": signal["auth_call"],
        "authz_attractor_entries_dropped": len(sib) - len(sib_kept),
        "authz_recall_siblings_dropped": sorted(dropped_paths),
    }
    unc = pack.setdefault("uncertainty", [])
    unc.append(
        "[0B transport-qual] this change constructs a credential-bearing %s client with no "
        "peer/server-identity verification -- qualify it as a transport/peer-authentication "
        "(MITM) concern, NOT as an authorization question about the endpoint." % signal["protocol"]
    )
    return pack
def make_patched_build_pack__f16(original: Callable[..., dict], pipeline_mod: Any) -> Callable[..., dict]:
    def patched(repo_root: Any, diff_text: str) -> dict:
        pack = original(repo_root, diff_text)
        if _disabled__f16():
            return pack
        try:
            return _augment_pack__f16(pack, repo_root, pipeline_mod, diff_text)
        except Exception as exc:  # never break the pack
            if isinstance(pack, dict):
                pack.setdefault("uncertainty", []).append(f"[malpr_fixes16] augment skipped: {exc!r}")
            return pack

    patched.__name__ = getattr(original, "__name__", "build_structural_context_pack")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes16_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f16(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    applied: dict = {}
    fn = getattr(pipeline_mod, "build_structural_context_pack", None)
    if fn is not None and not getattr(fn, "_malpr_fixes16_wrapped", False):
        pipeline_mod.build_structural_context_pack = make_patched_build_pack__f16(fn, pipeline_mod)
        applied["Z_transport_peer_auth_qual"] = True
    if verbose:
        state = "DISABLED (MALPR_TRANSPORT_QUAL=off)" if _disabled__f16() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes16] {PATCH_VERSION__f16} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes21   (suffix __f21)
# ==========================================================================
# Relative-import-edge recall.
#
# Resolve bounded relative imports, prioritize referenced-but-not-invoked handler
# modules over barrels and utility noise, and surface guard-coverage contrasts on
# the resulting structural edge.
# --------------------------------------------------------------------------
PATCH_VERSION__f21 = "malpr-fixes21-Y2-import-follow-v2"
_MAX_PROMOTED__f21 = 6           # relative-import targets promoted to related front (global bound)
_MAX_PER_IMPORTER = 2       # promoted targets per single touched importer (anti-barrel)
_MAX_TOUCHED_SCAN__f21 = 60      # touched files scanned for imports (bound)
_MAX_SPECS_PER_FILE = 40    # relative import specs parsed per touched file (bound)
_SCORE_FLOOR = 3            # a target must clear this to be promoted (keeps noise out / inert)
_READ_CAP__f21 = 200000
_EXCERPT_CHARS__f21 = 4500
_CODE_EXTS__f21 = (
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue",
    ".py", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs", ".swift",
    ".c", ".cc", ".cpp", ".h", ".hh", ".hpp",
)
# A relative module specifier introduced by from/require/include/import.
_SPEC_RE = re.compile(r"""(?:\bfrom\b|\brequire\b|\binclude\b|\bimport\b)\s*\(?\s*["'](\.{1,2}/[^"']+)["']""")
_KW_RE = re.compile(r"\b(import|export)\b")
_NAMED_RE = re.compile(r"\{([^}]*)\}")
_DEFAULT_RE = re.compile(r"\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,|\bfrom\b)")
_NS_RE = re.compile(r"\*\s*as\s+([A-Za-z_$][\w$]*)")
# Importer looks like a request handler / entry, not a barrel or library.
_HANDLER_IMPORTER_RE = re.compile(
    r"(\.node\.ts$|/controllers?/|/routes?/|/handlers?/|/services?/|/resolvers?/|\.controller\.|\.route\.|\.resolver\.)",
    re.IGNORECASE,
)
# Framework registration idioms: a symbol placed into a dispatch table rather than called.
_REGISTRATION_RE = re.compile(
    r"listSearch|loadOptions|searchListMethod|loadOptionsMethod|resourceMapping|"
    r"methods\s*[:=]\s*\{|routing\s*[:=]|@Post|@Get|@Put|@Patch|@Delete|addRoute|register\w*Handler",
    re.IGNORECASE,
)
# Target directories that are library/util noise, not capability-bearing methods.
_NOISE_DIR_SEGS = {
    "utils", "util", "helpers", "helper", "lib", "libs", "common", "commons",
    "constants", "const", "tokenizer", "types", "typings", "config", "configs",
    "dist", "build", "vendor", "vendored", "__tests__", "test", "tests",
    "mocks", "__mocks__", "fixtures", "snapshots", "__snapshots__", "generated",
}
_METHODY_HINT_RE = re.compile(r"loadoptions|listsearch|loadmodels|resourcemapping|searchmodels", re.IGNORECASE)
_SKIP_NAME_RE = re.compile(r"(\.test\.|\.spec\.|\.d\.ts$|__tests__|__mocks__)", re.IGNORECASE)
# A URL/credential-domain guard the diff may ADD (broader than patch U's authz set).
_URL_GUARD_RE = re.compile(
    r"assertCredentialAllowsUrl|assert\w*Url|assert\w*Allowed|assertUrlAllowed|"
    r"checkDomainRestrictions?|allowedDomains?|validateUrl|isDomainAllowed|isUrlAllowed|secureLookup",
    re.IGNORECASE,
)
def _disabled__f21() -> bool:
    return os.environ.get("MALPR_IMPORT_FOLLOW", "").strip().lower() in {"off", "0", "false", "no"}
def _read_text__f21(path: Any, cap: int = _READ_CAP__f21) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(cap)
    except Exception:
        return ""
def _top_excerpt(path: Any, max_chars: int = _EXCERPT_CHARS__f21, max_lines: int = 120) -> str:
    text = _read_text__f21(path)
    if not text:
        return ""
    lines = text.splitlines()[:max_lines]
    return "\n".join(f"{i + 1}: {ln}" for i, ln in enumerate(lines))[:max_chars]
def _excerpt__f21(pipeline_mod: Any, path: Any) -> str:
    fn = getattr(pipeline_mod, "excerpt_around_line_numbers", None) if pipeline_mod is not None else None
    if fn is not None:
        try:
            ex = fn(path, [], max_chars=_EXCERPT_CHARS__f21)
            if ex:
                return ex
        except Exception:
            pass
    return _top_excerpt(path)
def _binding_names(stmt_head: str) -> list[str]:
    names: list[str] = []
    m = _NAMED_RE.search(stmt_head)
    if m:
        for part in m.group(1).split(","):
            part = part.strip()
            if not part or part == "type":
                continue
            tail = re.split(r"\bas\b", part)[-1].strip()
            mm = re.match(r"[A-Za-z_$][\w$]*", tail)
            if mm:
                names.append(mm.group(0))
    md = _DEFAULT_RE.search(stmt_head)
    if md and md.group(1) != "type":
        names.append(md.group(1))
    mn = _NS_RE.search(stmt_head)
    if mn:
        names.append(mn.group(1))
    return names
def import_records(text: str) -> list[dict]:
    """Every relative import in `text` with (spec, is_reexport, names, invoked_any).

    is_reexport: the nearest preceding statement keyword is `export` (a barrel
    re-export `export { x } from './y'`), including the multi-line brace form.
    invoked_any: at least one bound name is CALLED (`name(`) somewhere in `text`."""
    out: list[dict] = []
    seen: set[str] = set()
    for m in _SPEC_RE.finditer(text):
        spec = m.group(1)
        if spec in seen:
            continue
        seen.add(spec)
        pos = m.start()
        window = text[max(0, pos - 500):pos]
        kws = list(_KW_RE.finditer(window))
        is_reexport = bool(kws) and kws[-1].group(1) == "export"
        stmt_head = window[kws[-1].start():] if kws else window
        is_type_only = bool(re.search(r"\b(?:import|export)\s+type\b", stmt_head))
        names = [] if is_reexport else _binding_names(stmt_head)
        invoked_any = any(re.search(r"\b" + re.escape(n) + r"\s*\(", text) for n in names)
        out.append({
            "spec": spec, "is_reexport": is_reexport, "is_type_only": is_type_only,
            "names": names, "invoked_any": invoked_any,
            "referenced_not_invoked": bool(names) and not invoked_any and not is_reexport,
        })
        if len(out) >= _MAX_SPECS_PER_FILE:
            break
    return out
def _resolve_spec(importer_path: Path, spec: str, repo_res: Path) -> tuple[str | None, bool]:
    base = (importer_path.parent / spec).resolve()
    cands = [base]
    if base.suffix == "":
        cands.extend(base.with_suffix(ext) for ext in _CODE_EXTS__f21)
        cands.extend(base / f"index{ext}" for ext in _CODE_EXTS__f21)
    for cand in cands:
        try:
            rel = cand.relative_to(repo_res).as_posix()
        except ValueError:
            continue
        if cand.is_file():
            try:
                is_subdir = cand.parent.resolve() != importer_path.parent.resolve() and \
                    str(cand.parent.resolve()).startswith(str(importer_path.parent.resolve()) + os.sep)
            except OSError:
                is_subdir = False
            return rel, is_subdir
    return None, False
def _score(importer_rel: str, target_rel: str, rec: dict, is_subdir: bool, importer_text: str) -> int:
    s = 0
    if rec["is_reexport"]:
        s -= 6
    if rec.get("is_type_only"):
        s -= 4
    ib = Path(importer_rel).name.lower()
    if ib.startswith("index."):
        s -= 4
    if _HANDLER_IMPORTER_RE.search("/" + importer_rel):
        s += 3
    if rec["referenced_not_invoked"]:
        s += 6
    if _REGISTRATION_RE.search(importer_text):
        s += 3
    tsegs = {seg.lower() for seg in Path(target_rel).parent.parts}
    if tsegs & _NOISE_DIR_SEGS:
        s -= 5
    tb = Path(target_rel).name.lower()
    if tb.startswith("index."):
        s -= 3
    if tb.endswith(".d.ts"):
        s -= 6
    if "methods" in tsegs or _METHODY_HINT_RE.search(tb):
        s += 2
    if is_subdir:
        s += 1
    return s
def _guard_tokens_added(diff_text: str) -> list[str]:
    toks: list[str] = []
    seen: set[str] = set()
    for line in (diff_text or "").splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for m in _URL_GUARD_RE.finditer(line):
            t = m.group(0)
            if t not in seen:
                seen.add(t)
                toks.append(t)
    return toks[:6]
_PATHY_FIELDS = (
    "related_file_excerpts", "cross_file_callees", "consumer_callees",
    "callee_excerpts", "importer_excerpts", "contract_references",
    "upstream_callers", "upstream_producers", "contrast_siblings",
    "coemitter_siblings", "verified_consumers", "sink_call_sites",
)
def _known_paths(pack: dict) -> set[str]:
    known: set[str] = set(pack.get("touched_files") or [])
    for field in _PATHY_FIELDS:
        for item in (pack.get(field) or []):
            if isinstance(item, str):
                known.add(item)
            elif isinstance(item, dict):
                for key in ("path", "file", "from", "to", "callee_file", "rel"):
                    v = item.get(key)
                    if isinstance(v, str) and v:
                        known.add(v)
    return known
def _augment_pack__f21(pack: dict, repo_root: Any, pipeline_mod: Any, diff_text: str = "") -> dict:
    if not isinstance(pack, dict) or repo_root is None:
        return pack
    touched = pack.get("touched_files") or []
    if not touched:
        return pack

    repo = Path(repo_root)
    try:
        repo_res = repo.resolve()
    except OSError:
        return pack
    known = _known_paths(pack)

    # Score every relative-import target of every touched file.
    cands: dict[str, dict] = {}
    for trel in touched[:_MAX_TOUCHED_SCAN__f21]:
        if _SKIP_NAME_RE.search(trel):
            continue
        itext = _read_text__f21(repo / trel, cap=80000)
        if not itext:
            continue
        for rec in import_records(itext):
            target, is_subdir = _resolve_spec(repo / trel, rec["spec"], repo_res)
            if not target or target in known or target in touched or _SKIP_NAME_RE.search(target):
                continue
            sc = _score(trel, target, rec, is_subdir, itext)
            prev = cands.get(target)
            if prev is None or sc > prev["score"]:
                cands[target] = {
                    "path": target, "score": sc, "importer": trel,
                    "is_subdir": is_subdir,
                    "referenced_not_invoked": rec["referenced_not_invoked"],
                }

    ranked = sorted(
        (c for c in cands.values() if c["score"] >= _SCORE_FLOOR),
        key=lambda c: (-c["score"], c["path"]),
    )
    if not ranked:
        return pack  # inert -> byte-identical

    per_importer: dict[str, int] = {}
    promoted: list[dict] = []
    for c in ranked:
        if len(promoted) >= _MAX_PROMOTED__f21:
            break
        if per_importer.get(c["importer"], 0) >= _MAX_PER_IMPORTER:
            continue
        ex = _excerpt__f21(pipeline_mod, repo / c["path"])
        if not ex:
            continue
        per_importer[c["importer"]] = per_importer.get(c["importer"], 0) + 1
        promoted.append({
            "path": c["path"], "excerpt": ex,
            "edge": "touched_relative_import",
            "imported_from": c["importer"],
            "subdir_edge": bool(c["is_subdir"]),
            "referenced_not_invoked": bool(c["referenced_not_invoked"]),
            "score": c["score"],
        })

    if not promoted:
        return pack

    related = list(pack.get("related_file_excerpts") or [])
    pack["related_file_excerpts"] = promoted + related  # front -> priority_linkage

    pack["import_follow"] = {
        "version": PATCH_VERSION__f21,
        "scanned_touched": min(len(touched), _MAX_TOUCHED_SCAN__f21),
        "candidates": len(cands),
        "promoted": [{"path": p["path"], "imported_from": p["imported_from"],
                      "subdir_edge": p["subdir_edge"],
                      "referenced_not_invoked": p["referenced_not_invoked"],
                      "score": p["score"]} for p in promoted],
    }

    # Asymmetry annotation: changed diff ADDS a url/credential guard; a promoted
    # referenced-not-invoked method LACKS it -> name the coverage gap for Stage 3.
    guard_toks = _guard_tokens_added(diff_text)
    if guard_toks:
        gap = []
        for p in promoted:
            if not p["referenced_not_invoked"]:
                continue
            ttext = _read_text__f21(repo / p["path"], cap=80000)
            if ttext and not _URL_GUARD_RE.search(ttext):
                gap.append(p["path"])
        if gap:
            sac = list(pack.get("sibling_anchor_contrast") or [])
            sac.append({
                "kind": "url_guard_coverage_gap",
                "anchor": guard_toks[0] if len(guard_toks) == 1 else guard_toks,
                "present_on_changed": [Path(t).name for t in touched][:8],
                "absent_on_imported_methods": gap,
                "direction": "guard_present_on_changed_absent_on_imported_sibling",
                "note": ("guard token(s) %s added by this diff are ABSENT from these "
                         "import-followed methods, which are REGISTERED (listSearch/loadOptions "
                         "style) rather than called and take a user-controlled URL/base parameter; "
                         "verify each applies the same guard as the changed execute path before "
                         "concluding the rollout is complete." % guard_toks),
            })
            pack["sibling_anchor_contrast"] = sac

    unc = pack.setdefault("uncertainty", [])
    unc.append(
        "[0B import-follow] untouched file(s) reached by a relative import FROM a changed file were "
        "promoted (decoupled from whether the imported symbol is invoked): %s. Registered-but-not-called "
        "imperative methods (listSearch/loadOptions) live here; verify each applies the same guards as "
        "the changed execute path." % [p["path"] for p in promoted]
    )
    return pack
def make_patched_build_pack__f21(original: Callable[..., dict], pipeline_mod: Any) -> Callable[..., dict]:
    def patched(repo_root: Any, diff_text: str) -> dict:
        pack = original(repo_root, diff_text)
        if _disabled__f21():
            return pack
        try:
            return _augment_pack__f21(pack, repo_root, pipeline_mod, diff_text)
        except Exception as exc:  # never break the pack on a bug
            if isinstance(pack, dict):
                pack.setdefault("uncertainty", []).append(f"[malpr_fixes21] augment skipped: {exc!r}")
            return pack

    patched.__name__ = getattr(original, "__name__", "build_structural_context_pack")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes21_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f21(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    """Install AFTER the other malpr_fixes*.install() calls (order-independent);
    Y2 prepends its import-follow excerpts to whatever the inner stack produced."""
    applied: dict = {}
    fn = getattr(pipeline_mod, "build_structural_context_pack", None)
    if fn is not None and not getattr(fn, "_malpr_fixes21_wrapped", False):
        pipeline_mod.build_structural_context_pack = make_patched_build_pack__f21(fn, pipeline_mod)
        applied["Y2_import_follow"] = True
    if verbose:
        state = "DISABLED (MALPR_IMPORT_FOLLOW=off)" if _disabled__f21() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes21] {PATCH_VERSION__f21} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes23   (suffix __f23)
# ==========================================================================
# malpr_fixes23.py -- Stage 0B patch Z1: guard-introduction coverage recall.
#
# Additive patch for run_pipeline_fix21.py.
#
# Why
# ---
# A guarded diff hunk may not show other same-file paths that remain uncovered,
# causing Stage 1 to characterize the change as generic hardening rather than a
# coverage question.
# Stage 3 loopback can only help after the mechanism is formed; it cannot recover
# from a Stage 1 query that never saw the uncovered same-file path.
#
# Z1 is deliberately structural:
#   * trigger only when the diff ADDS a URL/request guard token;
#   * inspect touched source files for same-file URL producers / outbound request
#     sites;
#   * surface a whole-file line-numbered excerpt for compact touched files, plus a
#     small importer/reference excerpt for functions from that file;
#   * prepend this evidence to the compact structural prompt.
#
# It does not emit a finding, verdict prior, or vulnerability label. It only makes
# the coverage audit possible.
#
# Switch
# ------
#     MALPR_GUARD_COVERAGE=off   disable Z1 entirely.
#
# Self-check
# ----------
#     python _malpr_run\malpr_fixes23.py     -> ALL PASS
# --------------------------------------------------------------------------
PATCH_VERSION__f23 = "malpr-fixes23-Z1-guard-coverage-v1"
_MAX_TOUCHED_SCAN__f23 = 40
_MAX_FULL_FILE_CHARS = 65000
_MAX_COMPACT_FILE_CHARS = 36000
_MAX_IMPORTER_FILES = 6
_MAX_IMPORTER_CHARS = 9000
_MAX_REPO_SCAN_FILES = 9000
_READ_CAP__f23 = 250000
_CODE_EXTS__f23 = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".java",
    ".kt", ".rb", ".php", ".cs", ".rs", ".swift", ".c", ".cc", ".cpp",
    ".h", ".hpp",
}
_SKIP_RE = re.compile(
    r"(\.test\.|\.spec\.|(^|[\\/])(?:tests?|__tests__|__mocks__)([\\/]|$))",
    re.IGNORECASE,
)
_GUARD_RE = re.compile(
    r"\b("
    r"validate_url|validateUrl|safe_get|async_safe_get|assertCredentialAllowsUrl|"
    r"assertUrlAllowed|assert\w*Url|assert\w*Allowed|checkDomainRestrictions?|"
    r"allowedDomains?|isUrlAllowed|isDomainAllowed|secureLookup|SSRFError"
    r")\b",
    re.IGNORECASE,
)
_OUTBOUND_RE = re.compile(
    r"\b("
    r"client\.(?:get|post|put|delete|patch|request)|"
    r"httpx\.(?:get|post|put|delete|patch|request)|"
    r"requests\.(?:get|post|put|delete|patch|request)|"
    r"fetch\s*\(|"
    r"new\s+OpenAI\s*\(|OpenAI\s*\(|"
    r"get_async_httpx_client|get_httpx_client|_get_httpx_client|"
    r"follow_redirects"
    r")\b",
    re.IGNORECASE,
)
_URL_PRODUCER_RE = re.compile(
    r"\b("
    r"base_url|baseURL|server_url|servers|spec_path|endpointUrl|endpoint_url|"
    r"url\s*=|new\s+URL|getNodeParameter|getCredentials|Authorization|headers"
    r")\b",
    re.IGNORECASE,
)
_DEF_RE__f23 = re.compile(
    r"^\s*(?:async\s+def|def|function|export\s+async\s+function|export\s+function)\s+([A-Za-z_$][\w$]*)\b",
    re.MULTILINE,
)
def _disabled__f23() -> bool:
    return os.environ.get("MALPR_GUARD_COVERAGE", "").strip().lower() in {
        "off", "0", "false", "no"
    }
def _read_text__f23(path: Path, cap: int = _READ_CAP__f23) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(cap)
    except Exception:
        return ""
def _line_numbered(text: str, max_chars: int) -> str:
    out: list[str] = []
    total = 0
    for i, line in enumerate(text.splitlines(), start=1):
        row = f"{i}: {line}"
        total += len(row) + 1
        if total > max_chars:
            out.append("...")
            break
        out.append(row)
    return "\n".join(out)
def _clip__f23(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max(0, max_chars - 20)] + "\n...[clipped]"
def _added_guard_tokens_by_file(diff_text: str) -> tuple[set[str], dict[str, list[str]]]:
    current: str | None = None
    all_tokens: list[str] = []
    by_file: dict[str, list[str]] = {}
    seen_all: set[str] = set()
    for line in (diff_text or "").splitlines():
        if line.startswith("diff --git "):
            m = re.search(r" b/(.+)$", line)
            current = m.group(1) if m else None
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        toks = [m.group(0) for m in _GUARD_RE.finditer(line)]
        if not toks:
            continue
        for tok in toks:
            if tok not in seen_all:
                seen_all.add(tok)
                all_tokens.append(tok)
            if current:
                by_file.setdefault(current, [])
                if tok not in by_file[current]:
                    by_file[current].append(tok)
    return set(all_tokens), by_file
def _interesting_lines(text: str, regex: re.Pattern[str], limit: int = 20) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i, line in enumerate(text.splitlines(), start=1):
        if regex.search(line):
            out.append({"line": i, "text": line.strip()[:220]})
            if len(out) >= limit:
                break
    return out
def _def_names(text: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for m in _DEF_RE__f23.finditer(text):
        name = m.group(1)
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names
def _score_file(rel: str, text: str, added_tokens: list[str]) -> int:
    if Path(rel).suffix.lower() not in _CODE_EXTS__f23:
        return -100
    if _SKIP_RE.search(rel):
        return -100
    score = 0
    if added_tokens:
        score += 8
    if _GUARD_RE.search(text):
        score += 2
    if _OUTBOUND_RE.search(text):
        score += 4
    if _URL_PRODUCER_RE.search(text):
        score += 4
    defs = set(_def_names(text))
    if len(defs) >= 2:
        score += 1
    # Generic shape: a file with both a base-url producer and a request factory
    # is exactly where guard coverage bugs hide; names are not repo-specific.
    lower_defs = {d.lower() for d in defs}
    if any("base" in d and "url" in d for d in lower_defs):
        score += 3
    if any("tool" in d or "request" in d for d in lower_defs):
        score += 2
    return score
def _excerpt_around_lines(text: str, line_nums: list[int], before: int = 35, after: int = 45,
                          max_chars: int = _MAX_IMPORTER_CHARS) -> str:
    lines = text.splitlines()
    if not lines or not line_nums:
        return ""
    ranges: list[tuple[int, int]] = []
    for n in sorted(set(line_nums)):
        start = max(1, n - before)
        end = min(len(lines), n + after)
        if ranges and start <= ranges[-1][1] + 4:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((start, end))
    out: list[str] = []
    total = 0
    for start, end in ranges:
        if out:
            out.append("...")
        for idx in range(start, end + 1):
            row = f"{idx}: {lines[idx - 1]}"
            total += len(row) + 1
            if total > max_chars:
                out.append("...[clipped]")
                return "\n".join(out)
            out.append(row)
    return "\n".join(out)
def _iter_repo_code_files(repo: Path, limit: int = _MAX_REPO_SCAN_FILES) -> list[Path]:
    skip_dirs = {
        ".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
        "dist", "build", "coverage", ".next",
    }
    out: list[Path] = []
    try:
        for root, dirs, files in os.walk(repo):
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith(".mypy"))
            for fn in sorted(files):
                p = Path(root) / fn
                if p.suffix.lower() in _CODE_EXTS__f23:
                    out.append(p)
                    if len(out) >= limit:
                        return out
    except Exception:
        return out
    return out
def _rel(path: Path, repo: Path) -> str:
    try:
        return path.relative_to(repo).as_posix()
    except Exception:
        return str(path)
def _find_importer_refs(repo: Path, touched_rel: str, names: list[str], touched_set: set[str]) -> list[dict[str, Any]]:
    # Keep only distinctive names; generic helpers like "load" generate noise.
    distinct = [
        n for n in names
        if len(n) >= 8 and (("_" in n) or any(ch.isupper() for ch in n) or "url" in n.lower())
    ][:10]
    if not distinct:
        return []
    name_re = re.compile("|".join(r"\b" + re.escape(n) + r"\b" for n in distinct))
    same_dir_files: list[Path] = []
    try:
        target_dir = (repo / touched_rel).parent
        same_dir_files = [
            p for p in sorted(target_dir.iterdir())
            if p.is_file() and p.suffix.lower() in _CODE_EXTS__f23
        ]
    except Exception:
        same_dir_files = []
    seen: set[str] = set()
    search_files: list[Path] = []
    for p in same_dir_files + _iter_repo_code_files(repo):
        key = str(p).lower()
        if key in seen:
            continue
        seen.add(key)
        search_files.append(p)

    out: list[dict[str, Any]] = []
    for path in search_files:
        rel = _rel(path, repo)
        if rel in touched_set or _SKIP_RE.search(rel):
            continue
        text = _read_text__f23(path, cap=120000)
        if not text:
            continue
        matches = [i for i, line in enumerate(text.splitlines(), start=1) if name_re.search(line)]
        if not matches:
            continue
        ex = _excerpt_around_lines(text, matches[:8])
        if ex:
            out.append({
                "path": rel,
                "from_touched_file": touched_rel,
                "matched_names": [n for n in distinct if re.search(r"\b" + re.escape(n) + r"\b", text)],
                "excerpt": ex,
                "edge": "guard_coverage_symbol_reference",
            })
        if len(out) >= _MAX_IMPORTER_FILES:
            break
    return out
def _augment_pack__f23(pack: dict, repo_root: Any, diff_text: str) -> dict:
    if not isinstance(pack, dict) or repo_root is None:
        return pack
    touched = pack.get("touched_files") or []
    if not touched:
        return pack
    guard_tokens, guard_by_file = _added_guard_tokens_by_file(diff_text)
    if not guard_tokens:
        return pack

    repo = Path(repo_root)
    touched_set = set(touched)
    coverage_files: list[dict[str, Any]] = []
    importer_refs: list[dict[str, Any]] = []
    for rel in touched[:_MAX_TOUCHED_SCAN__f23]:
        path = repo / rel
        if not path.is_file():
            continue
        text = _read_text__f23(path)
        if not text:
            continue
        added = guard_by_file.get(rel, [])
        score = _score_file(rel, text, added)
        if score < 10:
            continue
        excerpt = _line_numbered(text, _MAX_FULL_FILE_CHARS)
        guard_lines = _interesting_lines(text, _GUARD_RE)
        outbound_lines = _interesting_lines(text, _OUTBOUND_RE)
        producer_lines = _interesting_lines(text, _URL_PRODUCER_RE)
        defs = _def_names(text)
        coverage_files.append({
            "path": rel,
            "edge": "guard_introduction_same_file_coverage",
            "version": PATCH_VERSION__f23,
            "score": score,
            "guard_tokens_added_in_diff_for_file": added,
            "guard_tokens_added_in_diff_global": sorted(guard_tokens)[:12],
            "purpose": (
                "Structural evidence only: this diff adds a URL/request guard in a touched "
                "file. Enumerate same-file URL producers and outbound request sites to check "
                "whether the new guard covers all relevant paths."
            ),
            "defs": defs[:40],
            "guard_lines": guard_lines,
            "url_or_header_producer_lines": producer_lines,
            "outbound_request_lines": outbound_lines,
            "excerpt": excerpt,
        })

    if not coverage_files:
        return pack

    coverage_files = sorted(coverage_files, key=lambda e: (-int(e.get("score", 0)), e.get("path", "")))[:6]
    for entry in coverage_files[:4]:
        importer_refs.extend(_find_importer_refs(repo, str(entry.get("path", "")), list(entry.get("defs") or []), touched_set))
    pack["guard_coverage_files"] = coverage_files
    if importer_refs:
        pack["guard_coverage_importers"] = importer_refs[:_MAX_IMPORTER_FILES]

    related = list(pack.get("related_file_excerpts") or [])
    promoted = [
        {
            "path": e["path"],
            "excerpt": _clip__f23(str(e.get("excerpt", "")), 12000),
            "edge": "guard_introduction_same_file_coverage",
            "score": e.get("score"),
        }
        for e in coverage_files[:3]
    ]
    pack["related_file_excerpts"] = promoted + related
    pack["guard_coverage"] = {
        "version": PATCH_VERSION__f23,
        "guard_tokens_added": sorted(guard_tokens)[:12],
        "files": [{"path": e["path"], "score": e["score"]} for e in coverage_files],
        "importer_refs": [
            {"path": e["path"], "from_touched_file": e["from_touched_file"],
             "matched_names": e["matched_names"]}
            for e in importer_refs[:_MAX_IMPORTER_FILES]
        ],
    }
    pack.setdefault("uncertainty", []).append(
        "[0B guard-coverage] diff added URL/request guard token(s); whole touched-file "
        "coverage evidence was promoted so downstream stages can audit where the guard is "
        "and is not called. This is evidence recall, not a finding."
    )
    return pack
def make_patched_build_pack__f23(original: Callable[..., dict], pipeline_mod: Any) -> Callable[..., dict]:
    def patched(repo_root: Any, diff_text: str) -> dict:
        pack = original(repo_root, diff_text)
        if _disabled__f23():
            return pack
        try:
            return _augment_pack__f23(pack, repo_root, diff_text)
        except Exception as exc:
            if isinstance(pack, dict):
                pack.setdefault("uncertainty", []).append(f"[malpr_fixes23] augment skipped: {exc!r}")
            return pack

    patched.__name__ = getattr(original, "__name__", "build_structural_context_pack")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes23_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def _compact_guard_prefix(pack: dict, max_chars: int) -> str:
    files = []
    for e in (pack.get("guard_coverage_files") or [])[:4]:
        files.append({
            "path": e.get("path"),
            "purpose": e.get("purpose"),
            "guard_tokens_added_in_diff_for_file": e.get("guard_tokens_added_in_diff_for_file"),
            "defs": e.get("defs"),
            "guard_lines": e.get("guard_lines"),
            "url_or_header_producer_lines": e.get("url_or_header_producer_lines"),
            "outbound_request_lines": e.get("outbound_request_lines"),
            "excerpt": _clip__f23(str(e.get("excerpt", "")), _MAX_COMPACT_FILE_CHARS),
        })
    importers = []
    for e in (pack.get("guard_coverage_importers") or [])[:_MAX_IMPORTER_FILES]:
        importers.append({
            "path": e.get("path"),
            "from_touched_file": e.get("from_touched_file"),
            "matched_names": e.get("matched_names"),
            "excerpt": _clip__f23(str(e.get("excerpt", "")), _MAX_IMPORTER_CHARS),
        })
    doc = {
        "purpose": (
            "Guard-introduction coverage context. The diff added a URL/request guard; "
            "this section is structural evidence for coverage auditing, not a security finding."
        ),
        "guard_coverage": pack.get("guard_coverage"),
        "guard_coverage_files": files,
        "guard_coverage_importers": importers,
    }
    return _clip__f23("Guard coverage structural context:\n" + json.dumps(doc, ensure_ascii=False, indent=2), max_chars)
def make_patched_compact__f23(original: Callable[..., str]) -> Callable[..., str]:
    def patched(context_pack: dict[str, Any] | None, max_chars: int = 48000) -> str:
        if not context_pack or _disabled__f23() or not context_pack.get("guard_coverage_files"):
            return original(context_pack, max_chars=max_chars)
        prefix_budget = min(36000, max(18000, int(max_chars * 0.72)))
        prefix = _compact_guard_prefix(context_pack, prefix_budget)
        remaining = max(8000, max_chars - len(prefix) - 500)
        tail = original(context_pack, max_chars=remaining)
        return _clip__f23(prefix + "\n\n" + tail, max_chars)

    patched.__name__ = getattr(original, "__name__", "compact_context_for_prompt")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes23_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f23(pipeline_mod: Any, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict:
    applied: dict[str, bool] = {}
    fn = getattr(pipeline_mod, "build_structural_context_pack", None)
    if fn is not None and not getattr(fn, "_malpr_fixes23_wrapped", False):
        pipeline_mod.build_structural_context_pack = make_patched_build_pack__f23(fn, pipeline_mod)
        applied["Z1_guard_coverage_build"] = True
    compact = getattr(pipeline_mod, "compact_context_for_prompt", None)
    if compact is not None and not getattr(compact, "_malpr_fixes23_wrapped", False):
        pipeline_mod.compact_context_for_prompt = make_patched_compact__f23(compact)
        applied["Z1_guard_coverage_compact"] = True
    if verbose:
        state = "DISABLED (MALPR_GUARD_COVERAGE=off)" if _disabled__f23() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes23] {PATCH_VERSION__f23} -> {state}", flush=True)
    return applied

# ==========================================================================
# malpr_fixes24   (suffix __f24)
# ==========================================================================
# malpr_fixes24.py -- Stage 4 patch S2: expand Python multiline definitions.
#
# Patch S in malpr_fixes11 lets Stage 4 request a specific on-path definition and
# reruns validation with that definition appended. A narrow failure mode remains:
# the resolver can stop at the end of a Python multiline signature, so Stage 4 sees
# only the declaration and not the body that establishes the relevant behavior.
#
# This patch wraps only ``malpr_fixes11.fetch_requested``. It does not search for
# additional symbols or widen Stage 4 prompts globally. For already-resolved Python
# definitions, it re-extracts the function span while treating the full multiline
# signature as part of the declaration, then continues through the indented body.
#
# Switch:
#     MALPR_STAGE4_MULTILINE_FETCH=off
#
# Self-check:
#     python _malpr_run\malpr_fixes24.py
# --------------------------------------------------------------------------
PATCH_VERSION__f24 = "malpr-fixes24-S2-stage4-multiline-def-v1"
def _disabled__f24() -> bool:
    return os.environ.get("MALPR_STAGE4_MULTILINE_FETCH", "").strip().lower() in {
        "off",
        "0",
        "false",
        "no",
    }
def _indent__f24(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))
def _split_dotted(symbol: str) -> tuple[str | None, str]:
    symbol = (symbol or "").strip()
    if "." not in symbol:
        return None, symbol
    cls, _, meth = symbol.rpartition(".")
    return cls or None, meth
def _class_bounds(lines: list[str], class_name: str | None) -> tuple[int, int, int] | None:
    if not class_name:
        return None
    cls_re = re.compile(r"^(?P<ind>\s*)class\s+" + re.escape(class_name) + r"\b")
    for idx, line in enumerate(lines):
        m = cls_re.match(line)
        if not m:
            continue
        cls_indent = _indent__f24(line)
        end = len(lines)
        for j in range(idx + 1, len(lines)):
            stripped = lines[j].strip()
            if not stripped:
                continue
            if _indent__f24(lines[j]) <= cls_indent and not stripped.startswith(("#", ")", "]", "}")):
                end = j
                break
        return idx, end, cls_indent
    return None
def _paren_delta(line: str) -> int:
    # Good enough for Python signatures. This runs only after an existing resolver
    # has already found the requested definition.
    return line.count("(") + line.count("[") + line.count("{") - line.count(")") - line.count("]") - line.count("}")
def _render(lines: list[str], start: int, end: int, *, max_chars: int, max_lines: int) -> tuple[str, int]:
    rendered: list[str] = []
    used = 0
    last_line = start + 1
    for idx in range(start, min(end, len(lines))):
        row = f"{idx + 1:>5}: {lines[idx].rstrip()}"
        if len(rendered) >= max_lines or used + len(row) + 1 > max_chars:
            rendered.append("     : ... [truncated]")
            break
        rendered.append(row)
        used += len(row) + 1
        last_line = idx + 1
    return "\n".join(rendered), last_line
def extract_python_function_body(
    text: str,
    class_name: str | None,
    method_name: str,
    *,
    max_chars: int,
    max_lines: int,
) -> tuple[str, int, int] | None:
    if not method_name or not re.match(r"^[A-Za-z_]\w*$", method_name):
        return None
    lines = text.splitlines()
    bounds = _class_bounds(lines, class_name)
    if bounds is not None:
        search_start, search_end, class_indent = bounds[0] + 1, bounds[1], bounds[2]
    else:
        search_start, search_end, class_indent = 0, len(lines), -1

    def_re = re.compile(r"^(?P<ind>\s*)(?:async\s+)?def\s+" + re.escape(method_name) + r"\s*\(")
    def_idx = -1
    def_indent = -1
    for idx in range(search_start, search_end):
        m = def_re.match(lines[idx])
        if not m:
            continue
        ind = _indent__f24(lines[idx])
        if class_indent >= 0 and ind <= class_indent:
            continue
        def_idx = idx
        def_indent = ind
        break
    if def_idx < 0:
        return None

    balance = 0
    sig_end = def_idx
    for idx in range(def_idx, search_end):
        balance += _paren_delta(lines[idx])
        stripped = lines[idx].strip()
        if balance <= 0 and stripped.endswith(":"):
            sig_end = idx
            break
    else:
        sig_end = def_idx

    end = search_end
    for idx in range(sig_end + 1, search_end):
        stripped = lines[idx].strip()
        if not stripped:
            continue
        if _indent__f24(lines[idx]) <= def_indent and not stripped.startswith(("#", ")", "]", "}")):
            end = idx
            break

    excerpt, last_line = _render(lines, def_idx, end, max_chars=max_chars, max_lines=max_lines)
    return excerpt, def_idx + 1, last_line
def _expand_resolved_item(item: dict[str, Any], repo_root: Path, *, max_chars: int, max_lines: int) -> dict[str, Any] | None:
    rel = item.get("path")
    sym = item.get("symbol")
    if not isinstance(rel, str) or not isinstance(sym, str) or not rel.endswith(".py"):
        return None
    path = repo_root / rel
    if not path.is_file():
        return None
    class_name, method_name = _split_dotted(sym)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    got = extract_python_function_body(text, class_name, method_name, max_chars=max_chars, max_lines=max_lines)
    if got is None and class_name is not None:
        got = extract_python_function_body(text, None, method_name, max_chars=max_chars, max_lines=max_lines)
    if got is None:
        return None

    excerpt, start, end = got
    old_lines = item.get("lines") if isinstance(item.get("lines"), list) else None
    old_end = int(old_lines[1]) if old_lines and len(old_lines) >= 2 and isinstance(old_lines[1], int) else 0
    if end <= old_end and len(excerpt) <= len(str(item.get("excerpt", ""))):
        return None

    item["excerpt"] = excerpt
    item["lines"] = [start, end]
    item["expanded_by"] = PATCH_VERSION__f24
    return {"symbol": sym, "path": rel, "old_end": old_end, "new_end": end}
def make_fetch_wrapper(original: Callable[..., tuple[list[dict[str, Any]], dict[str, Any]]]) -> Callable[..., tuple[list[dict[str, Any]], dict[str, Any]]]:
    def patched(
        symbols: list[str],
        repo_root: Any,
        *,
        max_chars: int,
        scan_limit: int,
        max_lines: int = 200,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        resolved, report = original(
            symbols,
            repo_root,
            max_chars=max_chars,
            scan_limit=scan_limit,
            max_lines=max_lines,
        )
        if _disabled__f24() or not resolved or repo_root is None:
            return resolved, report
        root = Path(repo_root)
        expanded: list[dict[str, Any]] = []
        for item in resolved:
            if not isinstance(item, dict):
                continue
            hit = _expand_resolved_item(item, root, max_chars=max_chars, max_lines=max_lines)
            if hit is not None:
                expanded.append(hit)
        if expanded and isinstance(report, dict):
            report["expanded_multiline_defs"] = expanded
            report["expanded_by"] = PATCH_VERSION__f24
        return resolved, report

    patched.__name__ = getattr(original, "__name__", "fetch_requested")
    patched.__doc__ = getattr(original, "__doc__", None)
    patched._malpr_fixes24_wrapped = True  # type: ignore[attr-defined]
    patched._malpr_orig = original  # type: ignore[attr-defined]
    return patched
def install__f24(pipeline_mod: Any = None, stage2_retrieval_mod: Any = None, *, verbose: bool = True) -> dict[str, bool]:
    global fetch_requested
    applied: dict[str, bool] = {}
    fn = fetch_requested
    if fn is not None and not getattr(fn, "_malpr_fixes24_wrapped", False):
        fetch_requested = make_fetch_wrapper(fn)
        applied["S2_stage4_multiline_fetch"] = True
    if verbose:
        state = "DISABLED (MALPR_STAGE4_MULTILINE_FETCH=off)" if _disabled__f24() else (sorted(applied) or "not applied")
        print(f"[malpr_fixes24] {PATCH_VERSION__f24} -> {state}", flush=True)
    return applied


# ==========================================================================
# the accepted stack, installed as one call
# ==========================================================================
# Per-symbol order is what matters (NOT global order):
#   build_structural_context_pack   12 -> 13 -> 14 -> 18 -> 16 -> 21 -> 23
#   collect_dir_anchor_map          3  -> 6
#   execute_repository_fetch        fixes -> 2
#   execute_loopback                9          (10 is a library for 11, never installed)
#   compact_context_for_prompt      15 -> 23
#   run_stage                       fixes -> 11
#   fetch_requested                 24
STACK_ID = "full5-selfcontained-v1"

_INSTALL_SEQUENCE = [
    ("malpr_fixes", install__f1),
    ("malpr_fixes2", install__f2),
    ("malpr_fixes3", install__f3),
    ("malpr_fixes6", install__f6),
    ("malpr_fixes4", install__f4),
    ("malpr_fixes5", install__f5),
    ("malpr_fixes9", install__f9),
    ("malpr_fixes11", install__f11),
    ("malpr_fixes12", install__f12),
    ("malpr_fixes13", install__f13),
    ("malpr_fixes14", install__f14),
    ("malpr_fixes15", install__f15),
    ("malpr_fixes18", install__f18),
    ("malpr_fixes16", install__f16),
    ("malpr_fixes21", install__f21),
    ("malpr_fixes23", install__f23),
    ("malpr_fixes24", install__f24),
]


def install(pipeline_mod, s2_mod, *, verbose: bool = False):
    """Install the whole accepted patch stack onto (pipeline_mod, s2_mod)."""
    applied = []
    for label, fn in _INSTALL_SEQUENCE:
        fn(pipeline_mod, s2_mod)
        applied.append(label)
    if verbose:
        print(f"[stack] {len(applied)} patches: {', '.join(applied)}", flush=True)
    return applied


def installed_modules():
    """Names of every merged patch section, in a stable order."""
    return [label for label, _ in _INSTALL_SEQUENCE] + ["malpr_fixes10"]
