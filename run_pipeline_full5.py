#!/usr/bin/env python3
"""MalPR full5 entrypoint -- self-contained.

Depends on exactly one directory, ``full5/``, which holds six files:

    run_pipeline.py             base runner            (byte copy of fix4)
    stage2_retrieval.py         retrieval              (byte copy)
    stage2_repository_fetch.py  Stage 2 evidence fetch (byte copy)
    onnx_bge.py                 ONNX vector backend    (byte copy)
    malpr_patches.py            the 18 patch modules merged into one file
    kb_flat.py                  flat (repo-free) KB loader

full4/ is not read at runtime.  Regenerate full5/ with build_full5.py and prove
equivalence with _verify_full5_equiv.py.

Usage is identical to run_pipeline_full4.py, plus automatic flat-KB detection:
if --rag-kb-root points at a directory holding manifest.json and no repos/,
the flat loader is installed.

Escape hatches (env):
  MALPR_QUIET=off      unfiltered stdout, exactly like the original runner
  MALPR_HEADER=full    keep the original 20-line header
  MALPR_FIXES=off      disable the whole patch layer
  MALPR_KB_NAMESPACE   profile_id prefix for a flat KB (default "kb")
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
FULL5 = HERE / "full5"
FULL5_FILES = (
    "run_pipeline.py",
    "stage2_retrieval.py",
    "stage2_repository_fetch.py",
    "onnx_bge.py",
    "malpr_patches.py",
    "kb_flat.py",
)


# --------------------------------------------------------------------------
# argv handling
# --------------------------------------------------------------------------
def _split_argv(argv: list[str]) -> tuple[str | None, list[str]]:
    model_dir: str | None = None
    passthru: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--model-dir":
            if index + 1 >= len(argv):
                raise SystemExit("--model-dir requires an argument")
            model_dir = argv[index + 1]
            index += 2
            continue
        if arg.startswith("--model-dir="):
            model_dir = arg.split("=", 1)[1]
            index += 1
            continue
        passthru.append(arg)
        index += 1
    return model_dir, passthru


def _resolve_model_dir(given: str | None) -> str:
    if given is not None:
        if not Path(given).is_dir():
            raise SystemExit(f"--model-dir is not a directory: {given}")
        return given
    for candidate in (
        Path.cwd() / "_bge_model",
        HERE / "_bge_model",
        HERE.parent / "kb_build" / "_bge_model",
        Path.cwd() / "kb_build" / "_bge_model",
    ):
        if candidate.is_dir():
            return str(candidate)
    raise SystemExit("Cannot find BGE model directory. Pass --model-dir explicitly.")


def _kb_root_from_argv(passthru: list[str]) -> Path | None:
    for index, arg in enumerate(passthru):
        if arg == "--rag-kb-root" and index + 1 < len(passthru):
            return Path(passthru[index + 1])
        if arg.startswith("--rag-kb-root="):
            return Path(arg.split("=", 1)[1])
    return None


def _env_off(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"off", "0", "false", "no"}


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise SystemExit(f"{name} must be an integer, got: {raw}") from exc


def _stack_fingerprint() -> str:
    """Digest of the six full5 files, so a run can be traced to an exact stack."""
    digest = hashlib.sha256()
    for name in FULL5_FILES:
        path = FULL5 / name
        digest.update(name.encode("utf-8"))
        if path.is_file():
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:8]


# --------------------------------------------------------------------------
# provider aliases
# --------------------------------------------------------------------------
def _configure_current_deepseek(pipeline: Any) -> None:
    config = pipeline.PROVIDER_CONFIG.setdefault("deepseek", {})
    config.setdefault("base_url", "https://api.deepseek.com")
    config.setdefault("base_url_env", "DEEPSEEK_BASE_URL")
    config.setdefault("env_key", "DEEPSEEK_API_KEY")
    config["timeout"] = _int_env("MALPR_DEEPSEEK_TIMEOUT", int(config.get("timeout", 600)))
    config["max_tokens"] = _int_env("MALPR_DEEPSEEK_MAX_TOKENS", int(config.get("max_tokens", 8192)))
    pipeline.MODEL_ALIASES.update(
        {
            name: ("deepseek-v4-pro", "deepseek")
            for name in (
                "deepseek", "deepseek-best", "deepseek-current",
                "ds-best", "ds-current", "ds-v4-pro", "deepseek-v4-pro",
            )
        }
    )
    pipeline.MODEL_SETS["deepseek"] = ["deepseek-best"]
    pipeline.MODEL_SETS["deepseek-current"] = ["deepseek-best"]
    pipeline.MODEL_SETS["deepseek-v4"] = ["deepseek-best"]
    pipeline.MODEL_OUTPUT_LABELS["deepseek-v4-pro"] = "ds-pro"


# --------------------------------------------------------------------------
# stdout presentation
# --------------------------------------------------------------------------
_RULE_RE = re.compile(r"^=+\s*$")
_DROP_PREFIXES = ("[fix-", "[malpr_fixes", "[onnx]")
_DROP_LINE_RE = re.compile(r"^\s+A\?\s")
_KNOWLEDGE_RE = re.compile(r"\((\d+)\s+mechanisms?\s*/\s*(\d+)\s+stage entries?\)")
_HDR_KV_RE = re.compile(r"^\s{2}([A-Za-z][A-Za-z /]*?):\s*(.*)$")
_HDR_MODEL_RE = re.compile(r"^\s{4}-\s+(.*)$")
_HDR_LAST_KEY = "API calls/task"
_PROBLEM_MARKERS = ("✗", "FAIL", "failed", "could not", "disabled",
                    "未生效", "未应用", "未启用")


class _QuietStdout(io.TextIOBase):
    """Drops patch chatter and compacts the run header."""

    def __init__(self, target: Any, banner: str, compact_header: bool, flat_kb: bool) -> None:
        self._target = target
        self._banner = banner
        self._compact_header = compact_header
        self._flat_kb = flat_kb
        self._buffer = ""
        self._state = 0  # 0 before header, 1 collecting, 2 done
        self._header: list[str] = []

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        self._buffer += text
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            self._emit(line)
        return len(text)

    def flush(self) -> None:
        if self._buffer:
            self._emit(self._buffer)
            self._buffer = ""
        self._target.flush()

    def _out(self, line: str) -> None:
        self._target.write(line + "\n")
        self._target.flush()

    def _emit(self, line: str) -> None:
        if line.lstrip().startswith(_DROP_PREFIXES) or _DROP_LINE_RE.match(line):
            return
        if _RULE_RE.match(line) and line.strip():
            if not self._compact_header:
                self._out(line)
                return
            if self._state == 0:
                self._state = 1
                self._header = []
            return
        if self._state == 1:
            self._header.append(line)
            if _HDR_LAST_KEY in line:
                self._state = 2
                self._flush_header()
            return
        self._out(line)

    def _flush_header(self) -> None:
        values: dict[str, str] = {}
        models: list[str] = []
        for line in self._header:
            match = _HDR_KV_RE.match(line)
            if match:
                values[match.group(1).strip()] = match.group(2).strip()
                continue
            match = _HDR_MODEL_RE.match(line)
            if match:
                models.append(match.group(1).strip())

        knowledge = _KNOWLEDGE_RE.search(values.get("Knowledge", "") or "")
        units = [r for r in (values.get("Active KB repos", "") or "").split(",") if r.strip()]
        if self._flat_kb:
            kb = f"{knowledge.group(1)} mech / {knowledge.group(2)} entries" if knowledge else f"{len(units)} mech"
        else:
            kb = f"{len(units)} repos"
            if knowledge:
                kb += f" / {knowledge.group(1)} mech / {knowledge.group(2)} entries"
        index_raw = (values.get("RAG index", "") or "").rstrip("/\\")
        index_name = re.split(r"[/\\]", index_raw)[-1] if index_raw else "?"

        lines = [
            f"{self._banner} | KB {kb} | idx {index_name}",
            f"  model  {', '.join(models) or '?'} x{values.get('Runs/model', '1')} runs, "
            f"{values.get('Verdict policy', '?')}",
        ]
        if values.get("Diff file"):
            lines.append(f"  diff   {values['Diff file']}")
        if values.get("Repo root"):
            lines.append(f"  repo   {values['Repo root']}")
        suffix = ", ".join(
            part
            for part in (
                f"[{values.get('Output layout', '')}]" if values.get("Output layout") else "",
                f"{values.get('Total tasks', '')} tasks" if values.get("Total tasks") else "",
            )
            if part
        )
        lines.append(f"  out    {values.get('Output', '')}" + (f"   {suffix}" if suffix else ""))
        for line in lines:
            self._out(line)


# --------------------------------------------------------------------------
def _install_flat_kb(pipeline: Any, s2: Any, passthru: list[str], quiet: bool) -> bool:
    kb_root = _kb_root_from_argv(passthru)
    if kb_root is None or not (kb_root / "manifest.json").is_file():
        return False
    if (kb_root / "repos").is_dir():
        return False
    import kb_flat

    kb_flat.install(s2, pipeline, verbose=not quiet)
    if quiet:
        print(f"[stack] flat KB layout (namespace={kb_flat.namespace()!r})", flush=True)
    return True


def main() -> int:
    missing = [name for name in FULL5_FILES if not (FULL5 / name).is_file()]
    if missing:
        raise SystemExit(
            f"full5/ is incomplete, missing {missing}. Run: python build_full5.py --src full4 --dst full5 --force"
        )

    model_dir_arg, passthru = _split_argv(sys.argv[1:])
    model_dir = _resolve_model_dir(model_dir_arg)
    if not (Path(model_dir) / "onnx" / "model.onnx").exists() and not list(Path(model_dir).rglob("*.onnx")):
        raise SystemExit(f"{model_dir} has no .onnx weight file; ONNX path is unavailable.")

    sys.path.insert(0, str(FULL5))

    quiet = not _env_off("MALPR_QUIET")
    compact_header = quiet and os.environ.get("MALPR_HEADER", "").strip().lower() != "full"

    import stage2_retrieval as s2
    from onnx_bge import install as install_onnx

    install_onnx(s2, model_dir)
    if not quiet:
        print(f"[onnx] vector backend: {model_dir}", flush=True)

    import run_pipeline as pipeline

    _configure_current_deepseek(pipeline)
    flat_kb = _install_flat_kb(pipeline, s2, passthru, quiet)

    if _env_off("MALPR_FIXES"):
        banner = "MalPR full5 | stack OFF"
        if not quiet:
            print("[malpr_fixes] MALPR_FIXES=off; patch layer disabled", flush=True)
    else:
        import malpr_patches

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer if quiet else sys.stdout):
            applied = malpr_patches.install(pipeline, s2, verbose=not quiet)
        if quiet:
            for line in buffer.getvalue().splitlines():
                if any(marker in line for marker in _PROBLEM_MARKERS):
                    print(f"[stack] {line.strip()}", flush=True)
        banner = f"MalPR full5 | stack {_stack_fingerprint()} ({len(applied)} patches)"

    if quiet:
        sys.stdout = _QuietStdout(sys.stdout, banner, compact_header, flat_kb)

    sys.argv = [str(FULL5 / "run_pipeline.py")] + passthru
    try:
        return pipeline.main()
    finally:
        if isinstance(sys.stdout, _QuietStdout):
            stream = sys.stdout
            stream.flush()
            sys.stdout = stream._target


if __name__ == "__main__":
    raise SystemExit(main())
