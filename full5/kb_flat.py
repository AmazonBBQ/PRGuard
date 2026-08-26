#!/usr/bin/env python3
"""kb_flat.py -- load a KB with no per-repository layer.

Target layout (produced by ``kb_flatten.py``)::

    kb_flat/
      manifest.json                       single flat admission list
      mech/<MECHANISM-ID>/KB_MASTER.jsonl
      rubrics/*.stage_rubric.json

versus the current one::

    kb_local/
      repos/<repo>/manifest.json
      repos/<repo>/mech/<MECHANISM-ID>/KB_MASTER.jsonl
      repos/<repo>/rubrics/*.stage_rubric.json

Manifest schema::

    {
      "schema": "malpr-kb-flat-v1",
      "mechanisms": [
        {"mechanism_id": "...", "path": "mech/...", "entries": ["..."],
         "status": "active"}
      ]
    }

``status`` moves from per-repository to per-mechanism, so turning one mechanism
off no longer means turning off everything that happened to share a source repo.

Install like any other patch module -- it replaces two functions on
``stage2_retrieval`` and the name the base runner imported from it::

    import kb_flat; kb_flat.install(stage2_retrieval, run_pipeline_rag_fix4)

Nothing else changes: admission rules, entry validation, trigger aggregation,
corpus hashing and every downstream consumer keep the same shapes.

Profile id namespace
--------------------
``profile_id`` stays ``"<namespace>:<mechanism_id>"`` with a CONSTANT namespace
(default ``kb``) instead of a repository name.  Reason: the offline retrieval
evaluator builds its expectation as ``f"{rubric['repo']}:{mechanism_id}"``
(stage2_retrieval.py:3680).  Keeping a constant there means that join keeps
working with zero code copied out of the frozen module.  Set
``MALPR_KB_NAMESPACE`` to change it.  An empty namespace would require copying
``evaluate_recorded_runs`` into this file, so it is rejected loudly instead of
silently breaking offline eval.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

FLAT_SCHEMA = "malpr-kb-flat-v1"


def namespace() -> str:
    value = os.environ.get("MALPR_KB_NAMESPACE", "kb").strip()
    if not value:
        raise SystemExit(
            "MALPR_KB_NAMESPACE must not be empty: the offline evaluator joins "
            "expected mechanisms as '<namespace>:<mechanism_id>'."
        )
    return value


def make_flat_corpus_loader(s2: Any):
    """Build a drop-in replacement for stage2_retrieval.load_global_live_corpus."""

    CorpusValidationError = s2.CorpusValidationError

    def load_flat_corpus(kb_root: Path) -> dict[str, Any]:
        kb_root = Path(kb_root).resolve()
        manifest_path = kb_root / "manifest.json"
        if not manifest_path.is_file():
            raise CorpusValidationError(f"Flat KB manifest not found: {manifest_path}")

        manifest_bytes = manifest_path.read_bytes()
        manifest = s2._read_json(manifest_path)
        schema = str(manifest.get("schema") or "").strip()
        if schema != FLAT_SCHEMA:
            raise CorpusValidationError(
                f"Unexpected KB manifest schema {schema!r}, expected {FLAT_SCHEMA!r}"
            )

        source_files: dict[str, str] = {
            manifest_path.resolve().relative_to(kb_root).as_posix(): s2._sha256_bytes(manifest_bytes)
        }
        profiles: list[dict[str, Any]] = []
        active: list[str] = []
        skipped: list[dict[str, str]] = []
        seen_profile_ids: set[str] = set()
        seen_entry_ids: set[str] = set()
        ns = namespace()

        items = manifest.get("mechanisms", []) or []
        if not items:
            raise CorpusValidationError(f"Flat manifest lists no mechanisms: {manifest_path}")

        for item in items:
            if not isinstance(item, dict):
                raise CorpusValidationError(f"Non-object mechanism entry in {manifest_path}")
            mechanism_id = str(item.get("mechanism_id") or "").strip()
            if not mechanism_id:
                raise CorpusValidationError(f"Mechanism without mechanism_id in {manifest_path}")

            status = str(item.get("status") or "active").strip().casefold()
            if status != "active":
                skipped.append({"mechanism_id": mechanism_id, "status": status})
                continue

            profile_id = f"{ns}:{mechanism_id}"
            if profile_id in seen_profile_ids:
                raise CorpusValidationError(f"Duplicate mechanism profile: {profile_id}")
            seen_profile_ids.add(profile_id)
            active.append(mechanism_id)

            mechanism_dir = s2._safe_relative_path(kb_root, str(item.get("path") or ""))
            shard_path = mechanism_dir / "KB_MASTER.jsonl"
            if not shard_path.is_file():
                raise CorpusValidationError(
                    f"Manifest-listed KB shard missing for {profile_id}: {shard_path}"
                )
            shard_bytes = shard_path.read_bytes()
            source_files[shard_path.resolve().relative_to(kb_root).as_posix()] = s2._sha256_bytes(shard_bytes)

            allowed_ids = s2._normalize_list(item.get("entries"))
            if not allowed_ids:
                raise CorpusValidationError(
                    f"Manifest mechanism {profile_id} has no admitted entries"
                )
            by_id = {
                str(row.get("id")): row for row in s2._read_jsonl_entries(shard_path)
            }
            missing_ids = [entry_id for entry_id in allowed_ids if entry_id not in by_id]
            if missing_ids:
                raise CorpusValidationError(
                    f"Manifest {profile_id} references missing entries: {missing_ids}"
                )

            allowed_set = set(allowed_ids)
            entries: list[dict[str, Any]] = []
            for entry_id in allowed_ids:
                if entry_id in seen_entry_ids:
                    raise CorpusValidationError(f"Entry id is admitted more than once: {entry_id}")
                seen_entry_ids.add(entry_id)
                entry = by_id[entry_id]
                metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
                entry_mechanism = str(metadata.get("mechanism_id") or "").strip()
                if entry_mechanism and entry_mechanism != mechanism_id:
                    raise CorpusValidationError(
                        f"{entry_id} metadata.mechanism_id={entry_mechanism!r} "
                        f"does not match manifest mechanism {mechanism_id!r}"
                    )
                entries.append(entry)

            extra_live = [entry_id for entry_id in by_id if entry_id not in allowed_set]
            profile = s2._aggregate_profile(ns, mechanism_id, manifest_path, shard_path, entries)
            profile["unadmitted_shard_entry_ids"] = sorted(extra_live)
            profiles.append(profile)

        profiles.sort(key=lambda row: row["profile_id"])
        corpus_hash_payload = {
            "adapter": s2.CORPUS_ADAPTER_VERSION,
            "source_files": sorted(source_files.items()),
            "profile_entry_ids": [
                [row["profile_id"], row["entry_ids"]] for row in profiles
            ],
        }
        return {
            "adapter_version": s2.CORPUS_ADAPTER_VERSION,
            "scope": "global_live_manifest_union",
            "kb_root": str(kb_root),
            # key names kept for the base runner's header and index writer;
            # the flat KB has mechanisms, not repositories.
            "active_repos": sorted(active),
            "skipped_repos": sorted(skipped, key=lambda row: row["mechanism_id"]),
            "source_files": source_files,
            "corpus_hash": s2._sha256_text(s2._json_dumps(corpus_hash_payload)),
            "profiles": profiles,
            "profile_count": len(profiles),
            "entry_count": sum(len(row["entries"]) for row in profiles),
        }

    return load_flat_corpus


def make_flat_rubric_loader(s2: Any):
    """Rubrics move from repos/<repo>/rubrics/ to a single rubrics/ directory."""

    import json

    def load_flat_rubrics(kb_root: Path) -> dict[str, dict[str, Any]]:
        rubrics: dict[str, dict[str, Any]] = {}
        ns = namespace()
        for path in sorted((Path(kb_root) / "rubrics").glob("*.stage_rubric.json")):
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
                # evaluate_recorded_runs joins f"{repo}:{mechanism_id}"; the flat
                # KB has no repo, so the constant namespace stands in for it.
                "repo": ns,
                "role": value.get("role"),
                "oracle": value.get("oracle"),
                "expected_mechanisms": s2._normalize_list(stage2.get("expected_mechanisms")),
                "strict": bool(stage2.get("strict")),
                "path": str(path),
            }
        return rubrics

    return load_flat_rubrics


def install(s2: Any, pipeline_mod: Any | None = None, *, verbose: bool = False) -> None:
    """Swap the repo-layered loaders for the flat ones."""
    loader = make_flat_corpus_loader(s2)
    s2.load_global_live_corpus = loader
    s2._load_stage2_rubrics = make_flat_rubric_loader(s2)
    if pipeline_mod is not None:
        # the base runner did `from stage2_retrieval import load_global_live_corpus`,
        # so it holds its own module-level reference that must be swapped too
        pipeline_mod.load_global_live_corpus = loader
    if verbose:
        print(f"[kb-flat] flat KB layout active (namespace={namespace()!r})", flush=True)
