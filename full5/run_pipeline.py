#!/usr/bin/env python3
"""
Isolated original-fix4 Stage 0B + Stage 2 RAG development pipeline.

This standalone entrypoint keeps Stage 0B at the original fix4 contract.
Candidate-driven repository retrieval is owned by Stage 2 and is rendered as
a separate evidence block. It is intentionally not registered in any
existing launcher.

The base pipeline keeps the structural repository
context collection, but disables all built-in vulnerability knowledge:

  Stage 0 - structural repo code context collection
  Stage 1 - change analysis
  Stage 2 - global retrieval over every admitted live mechanism
  Stage 2.5 - structural review target plan from touched code/context
  Stage 3 - candidate threat construction from PR + structural context only
  Stage 4 - evidence validation from PR + structural context only
  Stage 5 - final verdict synthesis

It deliberately does not use PATTERN_DB, repo-profile LLM hints, hypothesis
matrices based on vulnerability families, target queues based on vulnerability
families, Stage 3 follow-up repair, or CVE candidate log refresh. Stage 2 uses
only entries explicitly admitted by active kb_local repo manifests, but it
searches their global union rather than restricting candidates to the current
repository. The repository context collector uses only structural signals such
as touched files, changed line excerpts, local imports, nearby files, and
symbol references.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from stage2_retrieval import (
    DEFAULT_EMBEDDING_MODEL,
    DEFAULT_EMBEDDING_REVISION,
    DEFAULT_QUERY_PREFIX,
    Stage2Config,
    Stage2Error,
    Stage2Retriever,
    ensure_index,
    evaluate_recorded_runs,
    load_global_live_corpus,
)
from stage2_repository_fetch import compact_repository_evidence_for_prompt


FIX3_BASE_SHA256 = "c88b41cd1133e053e5d40670aa5197680888f14197f86999010a7745b26572dc"
FIX4_BASE_SHA256 = "b6df71ff7f6393edff015c676619c938b0b3de68ca10dd0165532394651dc8d5"
RAG_DEVELOPMENT_STATUS = "stage2_repository_fetch_split_v1"
PIPELINE_IMPLEMENTATION_VERSION = (
    "fix4-stage0b-original-plus-stage2-repository-fetch-v0.5+full2-parser-resolver-v1"
)
VERDICT_POLICIES = ["high-recall", "practical"]
_INCLUDE_VERIFIED_CONSUMERS = True  # v1.7-P3b: include downstream verified-flag consumers (projection/query). Set False to disable.


PROVIDER_CONFIG = {
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "env_key": "OPENAI_API_KEY",
        "max_tokens_key": "max_completion_tokens",
        "fixed_temperature": 1.0,
        "max_tokens": 4096,
    },
    "openai_legacy": {
        "base_url": "https://api.openai.com/v1",
        "env_key": "OPENAI_API_KEY",
    },
    "openai_proxy": {
        "base_url": "https://deeprouter.top/v1",
        "env_key": "OPENAI_PROXY_KEY",
    },
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        "base_url_env": "DEEPSEEK_BASE_URL",
        "env_key": "DEEPSEEK_API_KEY",
        "timeout": 600,
        "max_tokens": 8192,
    },
    "deepseek_reasoner": {
        "base_url": "https://api.deepseek.com",
        "base_url_env": "DEEPSEEK_BASE_URL",
        "env_key": "DEEPSEEK_API_KEY",
        "timeout": 600,
    },
    "together": {
        "base_url": "https://api.together.xyz/v1",
        "env_key": "TOGETHER_API_KEY",
    },
    "kimi": {
        "base_url": "https://api.moonshot.cn/v1",
        "env_key": "KIMI_API_KEY",
        "fixed_temperature": 1.0,
        "timeout": 600,
        "max_tokens": 16384,
    },
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "env_key": "GROQ_API_KEY",
    },
    "anthropic": {
        "env_key": "ANTHROPIC_API_KEY",
    },
    "claude_proxy": {
        "base_url": "https://deeprouter.top/v1",
        "env_key": "CLAUDE_PROXY_KEY",
    },
}
PROVIDER_CONFIG["dashscope"] = {
    "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
    "base_url_env": "DASHSCOPE_BASE_URL",
    "env_key": "DASHSCOPE_API_KEY",
    "timeout": 300,
    "max_tokens": 4096,
}
PROVIDER_CONFIG["qwen_local"] = {
    "base_url": "http://127.0.0.1:8000/v1",
    "base_url_env": "QWEN_LOCAL_BASE_URL",
    "env_key": "QWEN_LOCAL_API_KEY",
    "allow_empty_api_key": True,
    "timeout": 600,
    "max_tokens": 8192,
}
PROVIDER_CONFIG["llm_cli"] = {
    "cli": "llm",
    "timeout": 600,
}


MODEL_ALIASES: dict[str, tuple[str, str]] = {
    "gpt55": ("gpt-5.5", "openai"),
    "gpt-5.5": ("gpt-5.5", "openai"),
    "gpt55-llm": ("openai-codex/gpt-5.5", "llm_cli"),
    "codex-gpt55": ("openai-codex/gpt-5.5", "llm_cli"),
    "openai-codex/gpt-5.5": ("openai-codex/gpt-5.5", "llm_cli"),
    "gpt55-proxy": ("gpt-5.5", "openai_proxy"),
    "sonnet": ("claude-sonnet-4-6", "claude_proxy"),
    "sonnet-direct": ("claude-sonnet-4-6", "anthropic"),
    "reasoner": ("deepseek-reasoner", "deepseek_reasoner"),
    "ds-reasoner": ("deepseek-reasoner", "deepseek_reasoner"),
    "deepseek-reasoner": ("deepseek-reasoner", "deepseek_reasoner"),
    "flash": ("deepseek-v4-flash", "deepseek"),
    "ds-flash": ("deepseek-v4-flash", "deepseek"),
    "deepseek-flash": ("deepseek-v4-flash", "deepseek"),
    "deepseek-v4-flash": ("deepseek-v4-flash", "deepseek"),
    "pro": ("deepseek-v4-pro", "deepseek"),
    "ds-pro": ("deepseek-v4-pro", "deepseek"),
    "deepseek-pro": ("deepseek-v4-pro", "deepseek"),
    "deepseek-v4-pro": ("deepseek-v4-pro", "deepseek"),
    "chat": ("deepseek-chat", "deepseek"),
    "ds-chat": ("deepseek-chat", "deepseek"),
    "deepseek-chat": ("deepseek-chat", "deepseek"),
    "qwen35b": ("qwen3.5-35b-a3b", "dashscope"),
    "qwen3.5-35b-a3b": ("qwen3.5-35b-a3b", "dashscope"),
    "qwen36b": ("qwen3.6-35b-a3b", "dashscope"),
    "qwen3.6-35b-a3b": ("qwen3.6-35b-a3b", "dashscope"),
    "qwen32b": ("qwen3-32b", "dashscope"),
    "qwen3-32b": ("qwen3-32b", "dashscope"),
    "qwen2.5-32b": ("qwen2.5-32b-instruct", "dashscope"),
    "qwen35b-local": ("qwen3.5-35b-a3b", "qwen_local"),
    "qwen36b-local": ("qwen3.6-35b-a3b", "qwen_local"),
}


MODEL_SETS = {
    "official": ["gpt55", "sonnet", "reasoner", "flash"],
    "tier1": ["gpt55", "sonnet"],
    "codex": ["gpt55-llm"],
    "qwen": ["qwen35b"],
    "deepseek": ["reasoner", "flash"],
}


MODEL_OUTPUT_LABELS = {
    "qwen3.5-35b-a3b": "qwen35b",
    "qwen3.6-35b-a3b": "qwen36b",
    "qwen3-32b": "qwen32b",
    "qwen2.5-32b-instruct": "qwen2.5-32b",
    "deepseek-v4-flash": "ds-flash",
    "deepseek-v4-pro": "ds-pro",
    "deepseek-reasoner": "ds-reasoner",
    "deepseek-chat": "ds-chat",
}


@dataclass(frozen=True)
class ModelSpec:
    model: str
    provider: str


@dataclass
class StageResult:
    stage: int
    name: str
    raw_response: str
    parsed: dict[str, Any] | None
    elapsed_seconds: float
    usage: dict[str, Any]
    error: str | None = None
    note: str | None = None
    cache_hit: bool | None = None
    prompt_chars: int | None = None
    prompt_tokens_rough: int | None = None
    attempts: int | None = None
    provider_elapsed_seconds: float | None = None
    finish_reason: str | None = None
    repair_attempts: int | None = None
    repair_elapsed_seconds: float | None = None
    repair_provider_elapsed_seconds: float | None = None
    repair_finish_reason: str | None = None


@dataclass
class PipelineResult:
    stages: list[StageResult]
    final_verdict: str | None = None
    final_response: str | None = None
    total_elapsed: float = 0.0
    total_tokens: dict[str, int] = field(default_factory=lambda: {"input": 0, "output": 0})

    @property
    def error_stages(self) -> list[int]:
        return [stage.stage for stage in self.stages if stage.error]


def safe_slug(value: str, fallback: str = "realworld") -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip()).strip("._-")
    return slug[:80] or fallback


def model_output_label(spec: ModelSpec) -> str:
    return MODEL_OUTPUT_LABELS.get(spec.model, spec.model.split("/")[-1])


def read_text_safely(path: Path, max_chars: int = 20000) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        data = raw.decode("utf-16", errors="replace")
    elif raw.startswith(b"\xef\xbb\xbf"):
        data = raw.decode("utf-8-sig", errors="replace")
    else:
        data = raw.decode("utf-8", errors="replace")
    return data[:max_chars]


def resolve_model_alias(name: str, provider: str | None = None) -> ModelSpec:
    key = name.strip()
    if key in MODEL_ALIASES:
        model, inferred_provider = MODEL_ALIASES[key]
        return ModelSpec(model=model, provider=provider or inferred_provider)
    if not provider:
        raise ValueError(f"Provider is required for custom model {name!r}")
    return ModelSpec(model=key, provider=provider)


def resolve_model_specs(
    model_args: list[str] | None,
    model_set: str | None,
    provider: str | None,
) -> list[ModelSpec]:
    names: list[str] = []
    if model_set:
        names.extend(MODEL_SETS[model_set])
    if model_args:
        names.extend(model_args)
    if not names:
        raise ValueError("Specify --model or --model-set")
    specs: list[ModelSpec] = []
    seen: set[tuple[str, str]] = set()
    for name in names:
        spec = resolve_model_alias(name, provider)
        key = (spec.model, spec.provider)
        if key not in seen:
            seen.add(key)
            specs.append(spec)
    return specs


def _post_with_retry(
    url: str,
    json_data: dict[str, Any],
    headers: dict[str, str],
    timeout: int | float,
    max_retries: int = 5,
) -> Any:
    import httpx

    for attempt in range(max_retries + 1):
        resp = httpx.post(url, json=json_data, headers=headers, timeout=timeout)
        if resp.status_code == 429 or resp.status_code >= 500:
            if attempt == max_retries:
                raise Exception(f"{resp.status_code}: {resp.text[:300]}")
            retry_after = resp.headers.get("Retry-After")
            if retry_after and retry_after.isdigit():
                wait = int(retry_after)
            else:
                wait = min(2 ** attempt * 5 + random.uniform(0, 3), 120)
            print(f"    {resp.status_code} -> retry {attempt + 1}/{max_retries} in {wait:.0f}s")
            time.sleep(wait)
            continue
        if resp.status_code >= 400:
            raise Exception(f"{resp.status_code}: {resp.text[:500]}")
        return resp
    return resp


def call_openai_compatible(
    system: str,
    user: str,
    model: str,
    base_url: str,
    api_key: str,
    temperature: float = 0.0,
    max_tokens: int = 4096,
    timeout: int | float = 120,
    max_tokens_key: str = "max_tokens",
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "temperature": temperature,
        max_tokens_key: max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    t0 = time.time()
    resp = _post_with_retry(
        f"{base_url}/chat/completions",
        json_data=payload,
        headers=headers,
        timeout=timeout,
    )
    elapsed = time.time() - t0
    data = resp.json()
    return {
        "content": data["choices"][0]["message"]["content"],
        "usage": data.get("usage", {}),
        "elapsed_seconds": round(elapsed, 2),
        "finish_reason": data["choices"][0].get("finish_reason", "unknown"),
    }


def call_anthropic(
    system: str,
    user: str,
    model: str,
    api_key: str,
    temperature: float = 0.0,
    max_tokens: int = 4096,
    timeout: int | float = 120,
) -> dict[str, Any]:
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }
    t0 = time.time()
    resp = _post_with_retry(
        "https://api.anthropic.com/v1/messages",
        json_data=payload,
        headers=headers,
        timeout=timeout,
    )
    elapsed = time.time() - t0
    data = resp.json()
    content = "".join(block["text"] for block in data["content"] if block["type"] == "text")
    return {
        "content": content,
        "usage": data.get("usage", {}),
        "elapsed_seconds": round(elapsed, 2),
        "finish_reason": data.get("stop_reason", "unknown"),
    }


def call_deepseek_reasoner(
    system: str,
    user: str,
    model: str,
    base_url: str,
    api_key: str,
    temperature: float = 0.0,
    max_tokens: int = 4096,
    timeout: int | float = 300,
) -> dict[str, Any]:
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    t0 = time.time()
    resp = _post_with_retry(
        f"{base_url}/chat/completions",
        json_data=payload,
        headers=headers,
        timeout=timeout,
    )
    elapsed = time.time() - t0
    data = resp.json()
    msg = data["choices"][0]["message"]
    return {
        "content": msg.get("content", ""),
        "reasoning_content": msg.get("reasoning_content", ""),
        "usage": data.get("usage", {}),
        "elapsed_seconds": round(elapsed, 2),
        "finish_reason": data["choices"][0].get("finish_reason", "unknown"),
    }


def call_llm_cli(system: str, user: str, model: str, timeout: int = 600) -> dict[str, Any]:
    cli = os.environ.get("LLM_CLI", PROVIDER_CONFIG["llm_cli"].get("cli", "llm"))
    cmd = [cli, "-m", model, "-s", system]
    child_env = os.environ.copy()
    child_env.setdefault("PYTHONIOENCODING", "utf-8")
    child_env.setdefault("PYTHONUTF8", "1")
    try:
        completed = subprocess.run(
            cmd,
            input=user,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ValueError(
            f"llm CLI executable not found: {cli}. Set LLM_CLI to the full path if needed."
        ) from exc
    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        stdout = (completed.stdout or "").strip()
        detail = stderr or stdout or f"exit code {completed.returncode}"
        raise RuntimeError(f"llm CLI failed for {model}: {detail}")
    return {"content": completed.stdout.strip(), "usage": {}}


def call_model(system: str, user: str, spec: ModelSpec, temperature: float) -> dict[str, Any]:
    if spec.provider == "llm_cli":
        timeout = int(PROVIDER_CONFIG["llm_cli"].get("timeout", 600))
        return call_llm_cli(system, user, spec.model, timeout)

    config = PROVIDER_CONFIG[spec.provider]
    api_key = os.environ.get(config["env_key"], "")
    if not api_key and not config.get("allow_empty_api_key"):
        raise ValueError(f"Missing env var: {config['env_key']}")
    if not api_key:
        api_key = "EMPTY"
    base_url = os.environ.get(config.get("base_url_env", ""), config.get("base_url", ""))
    effective_temp = config.get("fixed_temperature", max(temperature, config.get("min_temperature", 0)))
    timeout = config.get("timeout", 120)
    max_tokens = config.get("max_tokens", 4096)

    if spec.provider == "anthropic":
        return call_anthropic(system, user, spec.model, api_key, effective_temp, max_tokens, timeout)
    if not base_url:
        raise ValueError(f"Provider {spec.provider!r} has no base_url")
    if spec.provider == "deepseek_reasoner":
        return call_deepseek_reasoner(
            system,
            user,
            spec.model,
            base_url,
            api_key,
            effective_temp,
            max_tokens,
            timeout,
        )
    return call_openai_compatible(
        system,
        user,
        spec.model,
        base_url,
        api_key,
        effective_temp,
        max_tokens,
        timeout,
        config.get("max_tokens_key", "max_tokens"),
    )


def _strip_json_fences(text: str) -> str:
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json|JSON)?\s*\n?", "", cleaned)
    cleaned = re.sub(r"\n?```\s*$", "", cleaned)
    return cleaned.strip()


def _try_json_object(text: str) -> dict[str, Any] | None:
    variants = [
        text.strip(),
        re.sub(r",\s*([}\]])", r"\1", text.strip()),
    ]
    for candidate in variants:
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _balanced_json_object_candidates(text: str, max_candidates: int = 20) -> list[str]:
    candidates: list[str] = []
    starts = [idx for idx, char in enumerate(text) if char == "{"]
    for start in starts[:max_candidates]:
        stack: list[str] = []
        in_string = False
        escape = False
        for idx in range(start, len(text)):
            char = text[idx]
            if in_string:
                if escape:
                    escape = False
                elif char == "\\":
                    escape = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                stack.append("}")
            elif char == "[":
                stack.append("]")
            elif char in "}]":
                if not stack or stack[-1] != char:
                    break
                stack.pop()
                if not stack:
                    candidates.append(text[start:idx + 1])
                    break
    return candidates


def safe_parse_json(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    cleaned = _strip_json_fences(text)
    parsed = _try_json_object(cleaned)
    if parsed is not None:
        return parsed
    first = cleaned.find("{")
    last = cleaned.rfind("}")
    if first != -1 and last > first:
        parsed = _try_json_object(cleaned[first:last + 1])
        if parsed is not None:
            return parsed
    for candidate in _balanced_json_object_candidates(cleaned):
        parsed = _try_json_object(candidate)
        if parsed is not None:
            return parsed
    return None


JSON_REPAIR_SYSTEM = """
You repair malformed JSON emitted by another model. Preserve the semantic
content of the original response, but make the output valid JSON matching the
expected schema. Respond with JSON only.
""".strip()
STAGE_MAX_RETRIES = 2
STAGE_RETRY_DELAY = 2.0
JSON_REPAIR_MAX_RAW_CHARS = 60000


def _is_config_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "missing env var" in msg
        or "provider is required" in msg
        or "llm cli executable not found" in msg
    )


def _repair_json_output(
    stage_name: str,
    raw_response: str,
    expected_json_schema: str,
    spec: ModelSpec,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    start = time.time()
    raw_excerpt = raw_response[:JSON_REPAIR_MAX_RAW_CHARS]
    if len(raw_response) > JSON_REPAIR_MAX_RAW_CHARS:
        raw_excerpt += "\n...[raw response truncated before repair]"
    user_prompt = "\n\n".join(
        [
            f"Stage name: {stage_name}",
            "Expected JSON schema:",
            expected_json_schema,
            "Malformed model output to repair:",
            raw_excerpt,
        ]
    )
    result = call_model(JSON_REPAIR_SYSTEM, user_prompt, spec, 0.0)
    content = result.get("content", "")
    parsed = safe_parse_json(content)
    telemetry = {
        "raw_response": content,
        "usage": result.get("usage", {}),
        "elapsed_seconds": round(time.time() - start, 2),
        "provider_elapsed_seconds": result.get("elapsed_seconds"),
        "finish_reason": result.get("finish_reason"),
    }
    return parsed, telemetry


def run_stage(
    stage_num: int,
    stage_name: str,
    system_prompt: str,
    user_prompt: str,
    spec: ModelSpec,
    temperature: float,
    require_json: bool = False,
    expected_json_schema: str | None = None,
) -> StageResult:
    start = time.time()
    last_exc: Exception | None = None
    prompt_chars = len(system_prompt) + len(user_prompt)
    prompt_tokens_rough = prompt_chars // 4
    for attempt in range(STAGE_MAX_RETRIES + 1):
        try:
            result = call_model(system_prompt, user_prompt, spec, temperature)
            content = result.get("content", "")
            parsed = safe_parse_json(content)
            usage = result.get("usage", {})
            note = None
            repair_attempts = 0
            repair_elapsed_seconds = None
            repair_provider_elapsed_seconds = None
            repair_finish_reason = None
            if require_json and parsed is None and content.strip() and expected_json_schema:
                repair_attempts = 1
                try:
                    parsed, repair_telemetry = _repair_json_output(
                        stage_name,
                        content,
                        expected_json_schema,
                        spec,
                    )
                    repair_elapsed_seconds = repair_telemetry.get("elapsed_seconds")
                    repair_provider_elapsed_seconds = repair_telemetry.get("provider_elapsed_seconds")
                    repair_finish_reason = repair_telemetry.get("finish_reason")
                    usage = dict(usage or {})
                    usage["json_repair"] = repair_telemetry.get("usage", {})
                    note = (
                        "Recovered parseable JSON with JSON repair pass"
                        if parsed is not None
                        else "JSON repair pass did not recover parseable JSON"
                    )
                except Exception as exc:
                    note = f"JSON repair pass failed: {exc}"
            elapsed = round(time.time() - start, 2)
            return StageResult(
                stage=stage_num,
                name=stage_name,
                raw_response=content,
                parsed=parsed,
                elapsed_seconds=elapsed,
                usage=usage,
                note=note,
                prompt_chars=prompt_chars,
                prompt_tokens_rough=prompt_tokens_rough,
                attempts=attempt + 1,
                provider_elapsed_seconds=result.get("elapsed_seconds"),
                finish_reason=result.get("finish_reason"),
                repair_attempts=repair_attempts,
                repair_elapsed_seconds=repair_elapsed_seconds,
                repair_provider_elapsed_seconds=repair_provider_elapsed_seconds,
                repair_finish_reason=repair_finish_reason,
            )
        except Exception as exc:
            last_exc = exc
            if _is_config_error(exc) or attempt == STAGE_MAX_RETRIES:
                break
            time.sleep(STAGE_RETRY_DELAY)

    elapsed = round(time.time() - start, 2)
    return StageResult(
        stage=stage_num,
        name=stage_name,
        raw_response="",
        parsed=None,
        elapsed_seconds=elapsed,
        usage={},
        error=str(last_exc),
        prompt_chars=prompt_chars,
        prompt_tokens_rough=prompt_tokens_rough,
        attempts=(attempt + 1) if "attempt" in locals() else 0,
    )


def _finalize_pipeline(pipeline: PipelineResult, verbose: bool = False) -> PipelineResult:
    pipeline.total_elapsed = round(sum(stage.elapsed_seconds for stage in pipeline.stages), 2)
    pipeline.total_tokens = {"input": 0, "output": 0}
    for stage in pipeline.stages:
        usage = stage.usage or {}
        pipeline.total_tokens["input"] += usage.get("prompt_tokens", 0) + usage.get("input_tokens", 0)
        pipeline.total_tokens["output"] += usage.get("completion_tokens", 0) + usage.get("output_tokens", 0)
    if verbose:
        print(f"    Final verdict: {pipeline.final_verdict}")
        if pipeline.error_stages:
            print(f"    ERRORED stages: {pipeline.error_stages} -> task will be flagged, NOT scored")
        print(
            f"    Total: {pipeline.total_elapsed}s, "
            f"{pipeline.total_tokens['input']}+{pipeline.total_tokens['output']} tokens"
        )
    return pipeline


CODE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".h", ".hh", ".hpp",
    ".go", ".rs", ".java", ".kt", ".kts",
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".rb", ".php", ".cs", ".swift",
}

SKIP_REPO_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    "coverage", "__pycache__", ".pytest_cache", ".mypy_cache", ".venv",
    "venv", "env", "target", ".next", ".turbo", "assets", "images",
    "fonts", "fixtures", "snapshots", "__snapshots__", "testdata",
    "test_data",
}


def relpath(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_stage2_production_code_file(path: Path, repo_root: Path) -> bool:
    """Reject non-production files, symlinks, and repo-escape candidates."""

    if path.is_symlink() or not path.is_file():
        return False
    try:
        relative = path.resolve().relative_to(repo_root.resolve())
    except (OSError, ValueError):
        return False
    if relative.suffix.lower() not in CODE_EXTENSIONS:
        return False
    parts = {part.casefold() for part in relative.parts}
    if parts & {
        *{part.casefold() for part in SKIP_REPO_DIRS},
        "__fixtures__",
        "__mocks__",
        "fixture",
        "generated",
        "mocks",
        "test",
        "tests",
    }:
        return False
    file_name = relative.name.casefold()
    return not (
        ".spec." in file_name
        or ".test." in file_name
        or file_name.endswith("_test.go")
        or file_name.startswith("test_")
    )


def parse_diff_touched_files(diff_text: str) -> list[str]:
    touched: list[str] = []
    seen: set[str] = set()
    for line in diff_text.splitlines():
        if not line.startswith("+++ "):
            continue
        path = line[4:].strip()
        if path == "/dev/null":
            continue
        if path.startswith("b/"):
            path = path[2:]
        if path and path not in seen:
            seen.add(path)
            touched.append(path)
    return touched


def parse_diff_new_line_hits(diff_text: str) -> dict[str, list[int]]:
    hits: dict[str, list[int]] = {}
    current_path: str | None = None
    new_line: int | None = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            if path == "/dev/null":
                current_path = None
                continue
            current_path = path[2:] if path.startswith("b/") else path
            continue
        if line.startswith("@@ "):
            match = re.search(r"\+(\d+)(?:,\d+)?", line)
            new_line = int(match.group(1)) if match else None
            continue
        if current_path is None or new_line is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            hits.setdefault(current_path, []).append(new_line)
            new_line += 1
        elif line.startswith(" ") or line == "":
            new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            continue
    return hits


def normalize_diff_paths_for_repo(repo_root: Path, raw_paths: list[str]) -> tuple[list[str], dict[str, str]]:
    normalized: list[str] = []
    mapping: dict[str, str] = {}
    seen: set[str] = set()
    for raw in raw_paths:
        candidates = [raw]
        parts = Path(raw).parts
        candidates.extend("/".join(parts[idx:]) for idx in range(1, len(parts)))
        chosen = raw
        for candidate in candidates:
            if (repo_root / candidate).is_file():
                chosen = candidate
                break
        mapping[raw] = chosen
        if chosen not in seen:
            seen.add(chosen)
            normalized.append(chosen)
    return normalized, mapping


def excerpt_around_line_numbers(
    path: Path,
    line_numbers: list[int],
    max_chars: int = 6000,
    context_before: int = 14,
    context_after: int = 22,
) -> str:
    text = read_text_safely(path, max_chars=250000)
    if not text:
        return ""
    lines = text.splitlines()
    if not line_numbers:
        excerpt = "\n".join(f"{idx + 1}: {line}" for idx, line in enumerate(lines[:120]))
        return _clip(excerpt, max_chars)

    ranges: list[tuple[int, int]] = []
    for line_no in sorted(set(n for n in line_numbers if n > 0)):
        start = max(1, line_no - context_before)
        end = min(len(lines), line_no + context_after)
        if ranges and start <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
        else:
            ranges.append((start, end))

    chunks: list[str] = []
    for start, end in ranges:
        if chunks:
            chunks.append("...")
        for idx in range(start, end + 1):
            chunks.append(f"{idx}: {lines[idx - 1]}")
    return _clip("\n".join(chunks), max_chars)


def extract_changed_symbols_from_diff(diff_text: str, limit: int = 80) -> list[str]:
    symbol_patterns = [
        r"\bfunc\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(",
        r"\bdef\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]",
        r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=",
        r"\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*function\s*\(",
        r"^\s*(?:public|private|protected|static|async|export\s+)*[A-Za-z_][A-Za-z0-9_<>,\[\]\s*&:]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    ]
    compiled = [re.compile(pattern) for pattern in symbol_patterns]
    seen: set[str] = set()
    symbols: list[str] = []
    for raw_line in diff_text.splitlines():
        if raw_line.startswith(("+++", "---", "diff --git", "index ")):
            continue
        if not raw_line.startswith(("+", " ", "-")):
            continue
        line = raw_line[1:] if raw_line[:1] in {"+", " ", "-"} else raw_line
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


def iter_repo_code_files(repo_root: Path, limit: int = 8000) -> list[Path]:
    files: list[Path] = []
    for path in repo_root.rglob("*"):
        if len(files) >= limit:
            break
        if not path.is_file():
            continue
        rel_parts = set(path.relative_to(repo_root).parts)
        if rel_parts & SKIP_REPO_DIRS:
            continue
        if path.suffix.lower() not in CODE_EXTENSIONS:
            continue
        files.append(path)
    return files


def resolve_relative_imports(path: Path, repo_root: Path, max_files: int = 12) -> list[Path]:
    text = read_text_safely(path, max_chars=80000)
    if not text:
        return []
    specs = re.findall(
        r"(?:from|import|require|load|include)\s*(?:\(\s*)?[\"'](\.{1,2}/[^\"']+)[\"']",
        text,
    )
    specs.extend(re.findall(r"#include\s+[\"'](\.{1,2}/[^\"']+)[\"']", text))
    results: list[Path] = []
    seen: set[Path] = set()
    for spec in specs:
        base = (path.parent / spec).resolve()
        candidates = [base]
        if base.suffix == "":
            for ext in CODE_EXTENSIONS:
                candidates.append(base.with_suffix(ext))
            candidates.extend(base / f"index{ext}" for ext in CODE_EXTENSIONS)
        for candidate in candidates:
            try:
                candidate.relative_to(repo_root.resolve())
            except ValueError:
                continue
            if candidate.is_file() and candidate not in seen:
                seen.add(candidate)
                results.append(candidate)
                if len(results) >= max_files:
                    return results
    return results


def related_structural_files(repo_root: Path, touched_files: list[str], max_files: int = 36) -> list[Path]:
    candidates: list[Path] = []
    for rel in touched_files:
        path = repo_root / rel
        if not path.is_file():
            continue
        candidates.append(path)
        candidates.extend(resolve_relative_imports(path, repo_root))
        try:
            for sibling in sorted(path.parent.iterdir()):
                if not sibling.is_file() or sibling.suffix.lower() not in CODE_EXTENSIONS:
                    continue
                if sibling == path:
                    continue
                same_stem = sibling.stem == path.stem
                index_or_types = sibling.stem.lower() in {"index", "types", "schema", "model", "models"}
                if same_stem or index_or_types:
                    candidates.append(sibling)
        except OSError:
            pass

    out: list[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        out.append(path)
        if len(out) >= max_files:
            break
    return out


def collect_symbol_references(
    repo_root: Path,
    symbols: list[str],
    touched_files: list[str],
    max_files: int = 24,
    max_matches_per_file: int = 8,
    max_symbols: int = 60,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """(#4) Repo-wide grep for the changed/priority symbols. Returns (results, meta).

    Budget raised 30->60 symbols / 16->24 files vs the pure baseline, and every
    truncation is reported in `meta` so build_structural_context_pack can surface a
    concrete `uncertainty` note instead of a silent recall miss (#2). Callers should
    pass a *prioritised* symbol list (context keys + diff-added symbols first) so a
    decisive producer key is not crowded out of the budget by a large adaptor's
    function names (a by-id proxy selector failure)."""
    scan = [s for s in symbols if len(s) >= 3][:max_symbols]
    dropped = [s for s in symbols if len(s) >= 3][max_symbols:]
    meta: dict[str, Any] = {"scanned_symbols": len(scan), "dropped_symbols": dropped, "file_cap_hit": False}
    if not scan:
        return [], meta
    touched = set(touched_files)
    compiled = [(symbol, re.compile(rf"\b{re.escape(symbol)}\b")) for symbol in scan]
    results: list[dict[str, Any]] = []
    for path in iter_repo_code_files(repo_root):
        rel = relpath(path, repo_root)
        if rel in touched:
            continue
        text = read_text_safely(path, max_chars=120000)
        if not text:
            continue
        matches: list[dict[str, Any]] = []
        truncated = False
        for line_no, line in enumerate(text.splitlines(), start=1):
            hit_symbols = [symbol for symbol, pattern in compiled if pattern.search(line)]
            if not hit_symbols:
                continue
            matches.append({
                "line": line_no,
                "symbols": hit_symbols[:4],
                "text": line.strip()[:220],
            })
            if len(matches) >= max_matches_per_file:
                truncated = True
                break
        if matches:
            results.append({"path": rel, "matches": matches, "matches_truncated": truncated})
            if len(results) >= max_files:
                meta["file_cap_hit"] = True
                break
    return results, meta


# ============================================================================
# Stage 0B recall upgrade (structural-0B-recall-v1) — deterministic primitives
# layered on the pure structural scan. All grep/regex level, zero LLM, and NO
# dependency on a Stage-2 loop-back: they run in the always-on first pass.
#   #1 excerpt_full_functions        -> whole enclosing function (all branches)
#   #3 collect_dir_anchor_map        -> same-dir peer class->base/decorator map
#                                       + anchor CONTRAST (the sibling signal)
#   #4 extract_context_keys /        -> producer->consumer recall for context keys
#      prioritize_changed_symbols       so a decisive key is not crowded out
# The primitives only state STRUCTURAL FACTS; the "is this a vuln" judgement
# stays with Stage 4 (and, at runtime, the KB fetch_anchor).
# ============================================================================

_PY_LIKE = {".py"}
_RUST_VIS = r"(?:pub(?:\([^)]*\))?\s+|pub\s+)?"
_RUST_QUAL = r"(?:(?:async|unsafe|const)\s+)*"
_FUNC_HEADER_RE = re.compile(
    rf"^\s*(?:"
    rf"(?:async\s+)?def\s+\w+"                                    # python def
    rf"|class\s+\w+"                                               # class (py/ts/cs/java)
    rf"|{_RUST_VIS}{_RUST_QUAL}fn\s+\w+"                           # rust fn / async fn / pub(crate) fn
    rf"|func\s+(?:\([^)]*\)\s*)?\w+"                               # go func / method
    rf"|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+\w+"  # js/ts function
    rf"|(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:function\b|\([^;=]*=>)"  # js arrow
    rf"|(?:public|private|protected|internal|static|async|override|virtual|final|\s)*"
    rf"[\w<>\[\].]+\s+\w+\s*\([^;{{]*\)\s*\{{?\s*$"                # c#/java/ts method sig
    rf")"
)


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def enclosing_function_span(lines: list[str], idx: int, suffix: str, max_span: int = 400) -> tuple[int, int]:
    """(#1) 0-based inclusive (start, end) of the function/method enclosing line
    idx. Python uses indentation; brace languages use header + brace balance.
    Recall-first: mild over-capture is fine, dropping a sibling branch is not."""
    n = len(lines)
    if n == 0:
        return (0, 0)
    idx = max(0, min(idx, n - 1))
    header = None
    for j in range(idx, max(-1, idx - max_span), -1):
        if _FUNC_HEADER_RE.match(lines[j]):
            header = j
            break
    if header is None:
        return (max(0, idx - 14), min(n - 1, idx + 22))
    if suffix in _PY_LIKE:
        base_indent = _line_indent(lines[header])
        end = header
        for j in range(header + 1, min(n, header + max_span)):
            stripped = lines[j].strip()
            if not stripped:
                end = j
                continue
            if _line_indent(lines[j]) <= base_indent and not stripped[:1] in ")]}":
                break
            end = j
        return (header, min(end, n - 1))
    # brace languages: balance braces from the header line
    depth = 0
    seen_open = False
    end = min(n - 1, idx + 22)
    for j in range(header, min(n, header + max_span)):
        depth += lines[j].count("{") - lines[j].count("}")
        if "{" in lines[j]:
            seen_open = True
        end = j
        if seen_open and depth <= 0:
            break
    return (header, end)


def excerpt_full_functions(path: Path, line_numbers: list[int], max_chars: int = 9000) -> str:
    """(#1) Like excerpt_around_line_numbers but expands each changed line to its
    whole enclosing function, so a guard added on one branch cannot hide a sibling
    ungated branch (an all-branch authz case)."""
    text = read_text_safely(path, max_chars=250000)
    if not text:
        return ""
    lines = text.splitlines()
    if not line_numbers:
        excerpt = "\n".join(f"{i + 1}: {ln}" for i, ln in enumerate(lines[:120]))
        return _clip(excerpt, max_chars)
    suffix = path.suffix.lower()
    spans: list[tuple[int, int]] = []
    for ln in sorted(set(n for n in line_numbers if n > 0)):
        s, e = enclosing_function_span(lines, ln - 1, suffix)
        if spans and s <= spans[-1][1] + 1:
            spans[-1] = (spans[-1][0], max(spans[-1][1], e))
        else:
            spans.append((s, e))
    chunks: list[str] = []
    for s, e in spans:
        if chunks:
            chunks.append("...")
        for i in range(s, e + 1):
            chunks.append(f"{i + 1}: {lines[i]}")
    return _clip("\n".join(chunks), max_chars)


# (v1.2-B) NAME extraction from a function/method/class header line — the same header
# shapes enclosing_function_span/_FUNC_HEADER_RE anchor on, but capturing the identifier.
# Ordered most-specific-first; the c#/java method row requires a real modifier keyword
# (not bare whitespace) so it cannot misfire on ordinary "x = f(...)" statements.
_HEADER_NAME_RES = [
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+|pub\s+)?(?:(?:async|unsafe|const)\s+)*"
               r"fn\s+([A-Za-z_]\w*)\s*[<(]"),                                   # rust fn / async fn
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\("),                       # go func / method
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),                            # python def
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)"),  # js/ts function
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*[:=]"
               r"\s*(?:async\s*)?(?:function\b|\([^;=]*=>|[^;=]*=>)"),                    # js/ts arrow assigned to const/let/var
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_]\w*)"),  # class (py/ts/cs/java)
    re.compile(r"^\s*(?:(?:public|private|protected|internal|static|async|override|virtual|final)\s+)+"
               r"[\w<>\[\].]+\s+([A-Za-z_]\w*)\s*\("),                                    # c#/java/ts method sig
]


def _header_function_name(line: str) -> str | None:
    """The function/method/class NAME on a header line, or None if not a header."""
    for rx in _HEADER_NAME_RES:
        m = rx.match(line)
        if m:
            return m.group(1)
    return None


def changed_enclosing_names(path: Path, line_numbers: list[int]) -> list[str]:
    """(v1.2-B) NAMES of the functions/methods enclosing the changed lines, read from
    the file's header lines. This recovers names that are only CONTEXT in the diff —
    a signature left untouched while its body changed — which extract_changed_symbols
    (added/removed lines only) never sees. The keying identity for the contract scan:
    the proto RPC is named after the ENDPOINT function (SetSession), whose signature is
    context in the reference contract-authz diff, not after the changed body callee."""
    text = read_text_safely(path, max_chars=250000)
    if not text:
        return []
    lines = text.splitlines()
    suffix = path.suffix.lower()
    names: list[str] = []
    seen: set[str] = set()
    for ln in sorted(set(n for n in line_numbers if n > 0)):
        start, _end = enclosing_function_span(lines, ln - 1, suffix)
        nm = _header_function_name(lines[start]) if 0 <= start < len(lines) else None
        if nm and len(nm) >= 3 and nm not in seen:
            seen.add(nm)
            names.append(nm)
    return names


_CLASS_DEF_RES = [
    re.compile(r"^\s*class\s+(\w+)\s*\(([^)]*)\)\s*:"),  # python: class X(Base1, Base2):
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)"
               r"(?:\s+extends\s+([\w.]+))?(?:\s+implements\s+([\w., <>]+))?"),  # ts/js
    re.compile(r"^\s*(?:public|private|protected|internal|abstract|sealed|final|static|partial|\s)*"
               r"class\s+(\w+)\s*(?::|extends|implements)\s*([\w., <>]+)"),  # c#/java
]
_GO_TYPE_RE = re.compile(r"^\s*type\s+(\w+)\s+struct\b")
_DECORATOR_RE = re.compile(r"^\s*@(\w+)")


def extract_class_anchors(text: str) -> list[dict[str, Any]]:
    """Regex-level class -> {bases, decorators}. Bases = base/extended/implemented
    types (or, for Go, embedded struct types). Used to build the peer anchor map."""
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    pending: list[str] = []
    for i, line in enumerate(lines):
        mdec = _DECORATOR_RE.match(line)
        if mdec:
            pending.append(mdec.group(1))
            continue
        matched = False
        for rx in _CLASS_DEF_RES:
            m = rx.match(line)
            if not m:
                continue
            cls = m.group(1)
            bases: list[str] = []
            for g in m.groups()[1:]:
                if not g:
                    continue
                for b in re.split(r"[,\s]+", g.strip()):
                    b = b.strip().split("<")[0].split(".")[-1]
                    if b and b[:1].isalpha():
                        bases.append(b)
            out.append({"class": cls, "bases": bases, "decorators": list(pending)})
            matched = True
            break
        if not matched:
            mgo = _GO_TYPE_RE.match(line)
            if mgo:
                embedded: list[str] = []
                for j in range(i + 1, min(len(lines), i + 40)):
                    if "}" in lines[j]:
                        break
                    mm = re.match(r"^\*?([A-Z]\w+)$", lines[j].strip())
                    if mm:
                        embedded.append(mm.group(1))
                out.append({"class": mgo.group(1), "bases": embedded, "decorators": []})
        if not line.strip().startswith("@"):
            pending = []
    return out


def collect_dir_anchor_map(repo_root: Path, touched_files: list[str], max_peers: int = 40) -> dict[str, Any]:
    """(#3) For each touched file's directory, map same-dir peers -> their class
    anchors (base classes / decorators) and compute the ANCHOR CONTRAST: anchors
    carried by peers but absent on the touched file's own classes. That contrast is
    the sibling-endpoint signal (peers carry a policy-evaluating base class, the
    changed endpoint does not). The primitive states the fact; whether an anchor
    means "authz" is left to Stage 4 / the KB fetch_anchor."""
    touched_set = set(touched_files)
    dirs: dict[str, list[str]] = {}
    for rel in touched_files:
        dirs.setdefault(Path(rel).parent.as_posix(), []).append(rel)

    peer_class_map: list[dict[str, Any]] = []
    anchor_contrast: list[dict[str, Any]] = []
    peer_files: list[str] = []
    for d, touched_in_dir in dirs.items():
        dir_path = repo_root if d in (".", "") else repo_root / d
        if not dir_path.is_dir():
            continue
        touched_anchors: set[str] = set()
        for rel in touched_in_dir:
            tp = repo_root / rel
            if tp.is_file():
                for c in extract_class_anchors(read_text_safely(tp, 120000)):
                    touched_anchors.update(c["bases"])
                    touched_anchors.update(c["decorators"])
        peer_anchors: dict[str, list[str]] = {}
        count = 0
        try:
            for sib in sorted(dir_path.iterdir()):
                if count >= max_peers:
                    break
                if not sib.is_file() or sib.suffix.lower() not in CODE_EXTENSIONS:
                    continue
                sib_rel = relpath(sib, repo_root)
                if sib_rel in touched_set:
                    continue
                anchors = extract_class_anchors(read_text_safely(sib, 120000))
                if not anchors:
                    continue
                count += 1
                classes = []
                for c in anchors:
                    classes.append(c)
                    for a in c["bases"] + c["decorators"]:
                        peer_anchors.setdefault(a, []).append(f"{sib_rel}::{c['class']}")
                peer_class_map.append({"path": sib_rel, "classes": classes})
                if sib_rel not in peer_files:
                    peer_files.append(sib_rel)
        except OSError:
            continue
        for anchor, carriers in peer_anchors.items():
            if anchor in touched_anchors:
                continue
            anchor_contrast.append({
                "dir": d,
                "anchor": anchor,
                "present_on_peers": carriers[:6],
                "absent_on_touched": touched_in_dir,
            })
    return {
        "peer_class_map": peer_class_map[:max_peers],
        "anchor_contrast": anchor_contrast[:24],
        "peer_files": peer_files,
    }


_CTXKEY_SET_RES = [
    re.compile(r"ctxkey\.(\w+)"),
    re.compile(r"\.Set\(\s*[\w.]*?\b(\w+)\s*,"),
    re.compile(r"context\.WithValue\([^,]+,\s*[\w.]*?(\w+)\s*,"),
]


def extract_context_keys(diff_text: str) -> list[str]:
    """(#4) Context/request-key names SET on diff-ADDED lines. A key set on an added
    line is a producer; the untouched files that GET it are exactly the consumers
    the pure grep crowds out (by-id proxy selector -> distributor)."""
    keys: list[str] = []
    seen: set[str] = set()
    for raw in diff_text.splitlines():
        if not raw.startswith("+") or raw.startswith("+++"):
            continue
        line = raw[1:]
        for rx in _CTXKEY_SET_RES:
            for m in rx.finditer(line):
                k = m.group(1)
                if len(k) >= 4 and k[:1].isalpha() and k not in seen:
                    seen.add(k)
                    keys.append(k)
    return keys


def _added_line_symbols(diff_text: str, symbols: list[str]) -> set[str]:
    added = "\n".join(l[1:] for l in diff_text.splitlines()
                      if l.startswith("+") and not l.startswith("+++"))
    return {s for s in symbols if re.search(rf"\b{re.escape(s)}\b", added)}


def prioritize_changed_symbols(symbols: list[str], diff_text: str, context_keys: list[str]) -> list[str]:
    """(#4) Reorder so context keys and diff-added symbols come first -> they are not
    crowded out of the grep budget by a large adaptor's function names."""
    added = _added_line_symbols(diff_text, symbols)
    key_set = set(context_keys)

    def rank(s: str) -> int:
        return 0 if s in added else 1

    tail = sorted((s for s in symbols if s not in key_set), key=rank)
    return context_keys + tail


def rank_related_candidates(
    candidates: list[str],
    touched_files: list[str],
    context_keys: list[str],
    symbol_reference_context: list[dict[str, Any]],
    anchor_contrast: list[dict[str, Any]],
) -> list[str]:
    """v1.1 — order related files by the SPECIFICITY of their edge to the diff, so a
    file causally tied to the change outranks a mere same-directory neighbour and is
    not truncated out of the prompt budget. Strong edges: consumes a context key SET
    in the diff / references a changed symbol / carries a sibling anchor the changed
    file lacks. Frontend assets are demoted for a backend-dominant diff (and v.v.).
    Stable sort → ties keep their original (peers-first) order."""
    key_set = set(context_keys or [])
    consumer_paths: set[str] = set()
    symref_paths: set[str] = set()
    for r in symbol_reference_context or []:
        p = r.get("path")
        if not p:
            continue
        symref_paths.add(p)
        syms = {s for m in r.get("matches", []) for s in m.get("symbols", [])}
        if syms & key_set:
            consumer_paths.add(p)
    anchor_paths: set[str] = set()
    for c in anchor_contrast or []:
        for carrier in c.get("present_on_peers", []):
            anchor_paths.add(str(carrier).split("::")[0])

    def is_frontend(p: str) -> bool:
        pl = p.lower()
        return ("/web/" in pl or pl.startswith("web/")
                or pl.rsplit(".", 1)[-1] in {"js", "jsx", "vue", "css", "scss", "html"})

    backend_touched = sum(0 if is_frontend(t) else 1 for t in touched_files)
    backend_dominant = backend_touched >= (len(touched_files) - backend_touched)

    def score(p: str) -> int:
        s = 10
        if p in consumer_paths:
            s += 100
        if p in anchor_paths:
            s += 80
        if p in symref_paths:
            s += 60
        if is_frontend(p) and backend_dominant:
            s -= 150
        elif not is_frontend(p) and not backend_dominant:
            s -= 150
        return s

    return sorted(candidates, key=lambda p: -score(p))


# ============================================================================
# v1.2 — three more PURE-STATIC (grep/regex, zero-dependency) recall primitives,
# pushing name-edge recall to its ceiling while keeping Stage 0B knowledge-free:
#   A  expand_same_file_callees   -> 1-hop static call graph (case AUTHZ-CALLGRAPH)
#   B  collect_contract_references -> grep .proto/.graphql contracts (case AUTHZ-CONTRACT)
#   C  collect_importer_files      -> files that IMPORT a touched file (67494 caller)
# ============================================================================

_CALL_RE = re.compile(r"\b([A-Za-z_]\w{2,})\s*\(")
_CALL_STOP = {
    "if", "for", "while", "switch", "return", "func", "def", "function", "class",
    "catch", "print", "println", "printf", "sprintf", "len", "cap", "make", "new",
    "append", "range", "int", "str", "string", "bool", "error", "fmt", "log",
    "require", "import", "export", "const", "let", "var", "await", "async", "typeof",
    "throw", "super", "this", "self", "map", "filter", "reduce", "forEach", "type",
    "interface", "struct", "enum", "defer", "recover", "panic", "go", "select",
}


def _find_callee_def_span(lines: list[str], name: str, suffix: str,
                          changed_spans: list[tuple[int, int]]) -> tuple[int, int] | None:
    pat = re.compile(
        rf"^\s*(?:export\s+|default\s+|public\s+|private\s+|protected\s+|static\s+|async\s+"
        rf"|func\s+|def\s+|function\s+|const\s+|let\s+|var\s+)*"
        rf"(?:\([^)]*\)\s*)?{re.escape(name)}\s*(?:[:=]\s*(?:async\s*)?)?\("
    )
    for i, ln in enumerate(lines):
        if any(s <= i <= e for s, e in changed_spans):
            continue
        if pat.match(ln):
            return enclosing_function_span(lines, i, suffix)
    return None


def expand_same_file_callees(path: Path, line_numbers: list[int],
                             max_callees: int = 8, max_chars: int = 7000) -> list[dict[str, Any]]:
    """(v1.2-A / v1.4-A) For each changed function, pull the full body of the functions
    it CALLS that are defined in the SAME file — a 1-hop static call-graph step, so a
    sink one callee deeper than the changed function stays visible.

    (v1.4-A) Callees are RANKED by call-site PROXIMITY to the actual changed lines —
    pure diff geometry, NOT sink semantics: the callee whose call the diff introduced or
    sits next to ranks first, so a decisive helper that is a *late* call in a long
    function (crowded past the cap by mere source order) is no longer dropped. This keys
    on WHERE the diff is, never on what the callee does (no event/emit/write heuristic),
    so it stays on the structural (D) side. case AUTHZ-CALLGRAPH: changeUserEmail is called deep
    in ChangeUserHuman, next to the changed verified-flip path, behind Validate/…WriteModel
    in source order -> proximity floats it up; whether that suffices is falsifiable on the
    real diff (if the decisive call sits far from every changed line, this case needs R)."""
    text = read_text_safely(path, max_chars=250000)
    if not text:
        return []
    lines = text.splitlines()
    suffix = path.suffix.lower()
    changed_idx = sorted(set(n - 1 for n in line_numbers if n > 0))
    changed_spans = [enclosing_function_span(lines, ci, suffix) for ci in changed_idx]
    if not changed_spans:
        return []
    # collect each callee once, with its appearance order and every call-site line index
    called: dict[str, dict[str, Any]] = {}
    order = 0
    for s, e in changed_spans:
        for i in range(s, min(e + 1, len(lines))):
            for m in _CALL_RE.finditer(lines[i]):
                nm = m.group(1)
                if len(nm) < 3 or nm in _CALL_STOP:
                    continue
                rec = called.get(nm)
                if rec is None:
                    called[nm] = {"order": order, "sites": [i]}
                    order += 1
                else:
                    rec["sites"].append(i)

    def proximity(rec: dict[str, Any]) -> int:
        # min line-distance from any of this callee's call-sites to any changed line
        if not changed_idx:
            return 0
        return min(min(abs(c - d) for d in changed_idx) for c in rec["sites"])

    ranked = sorted(called.items(), key=lambda kv: (proximity(kv[1]), kv[1]["order"]))
    out: list[dict[str, Any]] = []
    for nm, rec in ranked:
        if len(out) >= max_callees:
            break
        span = _find_callee_def_span(lines, nm, suffix, changed_spans)
        if not span:
            continue
        s, e = span
        excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
        prox = proximity(rec)
        out.append({"callee": nm, "excerpt": _clip(excerpt, max_chars),
                    "call_proximity": prox, "on_changed_line": prox == 0})
    return out


STRUCTURAL_SCAN_EXTENSIONS = {".proto", ".graphql", ".graphqls", ".gql", ".thrift"}


def iter_repo_files_by_ext(repo_root: Path, exts: set[str], limit: int = 4000) -> list[Path]:
    files: list[Path] = []
    for path in repo_root.rglob("*"):
        if len(files) >= limit:
            break
        if not path.is_file():
            continue
        if set(path.relative_to(repo_root).parts) & SKIP_REPO_DIRS:
            continue
        if path.suffix.lower() in exts:
            files.append(path)
    return files


_AFFINITY_STOP = {
    "internal", "command", "commands", "service", "services", "proto", "protos",
    "index", "test", "tests", "api", "grpc", "http", "server", "handler", "handlers",
    "beta", "src", "lib", "libs", "pkg", "app", "apps", "model", "models", "controller",
    "controllers", "middleware", "util", "utils", "helper", "helpers", "common", "core",
}


def _path_affinity_tokens(touched_files: list[str]) -> set[str]:
    """(v1.2-B) Directory/name tokens of the changed files, minus generic scaffolding,
    used to rank a contract file in the SAME feature area first (…/session/… ~
    session_service.proto). Pure path structure — no knowledge, no content."""
    toks: set[str] = set()
    for rel in touched_files:
        for part in re.split(r"[/\\._\-]", rel.lower()):
            if len(part) >= 4 and part not in _AFFINITY_STOP and not part.isdigit():
                toks.add(part)
    return toks


_CONTRACT_MSG_KWS = ("message", "type", "input", "interface")


def _balanced_block_end(lines: list[str], start: int, max_span: int = 160) -> int:
    """End index (inclusive) of the brace-delimited block opened at/after `start`."""
    depth = 0
    seen = False
    for j in range(start, min(len(lines), start + max_span)):
        depth += lines[j].count("{") - lines[j].count("}")
        if "{" in lines[j]:
            seen = True
        if seen and depth <= 0:
            return j
    return min(len(lines) - 1, start + max_span)


def collect_contract_references(repo_root: Path, symbols: list[str],
                                touched_files: list[str] | None = None,
                                max_files: int = 8, context: int = 40) -> list[dict[str, Any]]:
    """(v1.2-B / v1.5-B2) Grep RPC / command names in NON-code contract files
    (.proto/.graphql/...) and return the FULL endpoint contract — not just the rpc line:
      (1) the rpc block + its `auth_option`/permission annotation (wide window), and any
          SIBLING rpc that sits within the window (the guard-keeping contrast), PLUS
      (2) the rpc's `<Name>Request` / `<Name>` message/type block (caller-supplied id,
          fields marked ignored/deprecated).
    The case AUTHZ-CONTRACT VERDICT needs ALL of {auth_option, request schema, sibling}; the
    earlier ±16 window delivered only `auth_option`, so Stage 4 still downgraded on
    reachability (the caller-supplied `session_id` + ignored `session_token` live in the
    request message ~100 lines from the rpc line, outside the old window).

    `symbols` = the ENCLOSING-FUNCTION names of the changed lines (SetSession); keying on
    the enclosing name surfaces the endpoint contract and avoids dragging in unrelated
    protos (case AUTHZ-CALLGRAPH). Ties broken by PATH AFFINITY (same-feature contract first)."""
    scan = [s for s in symbols if len(s) >= 3][:40]
    if not scan:
        return []
    name_res = [re.compile(rf"\b{re.escape(s)}\b") for s in scan]
    # message/type/input block openers named after a query name (SetSession -> SetSessionRequest)
    msg_kw = "|".join(_CONTRACT_MSG_KWS)
    msg_res = [re.compile(rf"^\s*(?:{msg_kw})\s+{re.escape(s)}\w*\b") for s in scan]
    affinity = _path_affinity_tokens(touched_files or [])
    scored: list[tuple[int, int, dict[str, Any]]] = []
    for path in iter_repo_files_by_ext(repo_root, STRUCTURAL_SCAN_EXTENSIONS):
        text = read_text_safely(path, max_chars=200000)
        if not text:
            continue
        lines = text.splitlines()
        ranges: list[tuple[int, int]] = []
        n_hits = 0
        for i, ln in enumerate(lines):
            if any(p.search(ln) for p in name_res):  # (1)+(sibling) wide window around the rpc/name
                n_hits += 1
                ranges.append((max(0, i - context), min(len(lines) - 1, i + context)))
            if any(p.match(ln) for p in msg_res):     # (2) full request/response message block
                n_hits += 1
                ranges.append((i, _balanced_block_end(lines, i)))
        if not ranges:
            continue
        ranges.sort()
        merged: list[tuple[int, int]] = []
        for lo, hi in ranges:
            if merged and lo <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        rel = relpath(path, repo_root)
        aff = sum(1 for t in affinity if t in rel.lower())
        chunks: list[str] = []
        for lo, hi in merged[:6]:
            if chunks:
                chunks.append("...")
            for j in range(lo, hi + 1):
                chunks.append(f"{j + 1}: {lines[j]}")
        scored.append((aff, n_hits, {"path": rel, "excerpt": _clip("\n".join(chunks), 7000)}))
    # highest path-affinity first, then most hits, then path (deterministic tie-break)
    scored.sort(key=lambda t: (-t[0], -t[1], t[2]["path"]))
    return [r for _a, _h, r in scored[:max_files]]


_IMPORT_HINT_RE = re.compile(r"\b(?:import|from|require|use|include)\b")


def collect_importer_files(repo_root: Path, touched_files: list[str], max_files: int = 10) -> list[str]:
    """(v1.2-C) Files that IMPORT a touched file (by module basename), i.e. consumers
    that reference the changed module WITHOUT sharing a changed symbol name — the
    name-edge blind spot (a caller/consumer that uses the changed module's return
    value or re-exports it). Grep-level, imports scanned near the file head."""
    tokens: set[str] = set()
    for rel in touched_files:
        stem = Path(rel).stem
        if len(stem) >= 5 and stem.lower() not in {"index", "types", "main", "utils", "helpers", "common"}:
            tokens.add(stem)
    if not tokens:
        return []
    tok_pats = [(t, re.compile(rf"[\"'`/]{re.escape(t)}(?:[\"'`.]|$)")) for t in tokens]
    touched_set = set(touched_files)
    results: list[str] = []
    for path in iter_repo_code_files(repo_root):
        rel = relpath(path, repo_root)
        if rel in touched_set:
            continue
        text = read_text_safely(path, max_chars=40000)
        if not text:
            continue
        head = "\n".join(text.splitlines()[:80])
        for _t, pat in tok_pats:
            for ln in head.splitlines():
                if _IMPORT_HINT_RE.search(ln) and pat.search(ln):
                    results.append(rel)
                    break
            else:
                continue
            break
        if len(results) >= max_files:
            break
    return results


# ============================================================================
# v1.6 UPSTREAM / LATERAL primitives — the two Stage-4 REACHABILITY gaps the
# downstream primitives (callee/contract/importer/full-fn) structurally skip:
#   P1 collect_upstream_producers -> who MINTS a resource the changed fn READS
#      (case AUTHZ-BRANCH: loginname.ts createSessionAndUpdateCookie mints the __session
#       cookie BEFORE the policy gate -> proves the ungated sessionCookie branch is reachable)
#   P2 collect_contrast_siblings  -> the peer that does the SAME op the SAFE way
#      (case AUTHZ-CALLGRAPH: VerifyHumanEmail requires crypto.VerifyCode vs the no-code
#       changeUserEmail verified-event sink)
# Both walk UP/SIDEWAYS (reverse/lateral), so they are noisier than the downstream
# hops -> tightly capped, SAME-DIR-first, keyed on DISTINCTIVE shared identifiers.
# ============================================================================
_RESOURCE_NOUN_RE = re.compile(r"cookie|session|token|ticket|credential|grant|nonce|secret|jwt|apikey|passcode", re.I)
_LONG_ID_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{6,})\b")
_PASCAL_HUMP_RE = re.compile(r"[A-Z][a-z0-9]{2,}")
_SAFE_VERBS = ("verify", "check", "validate", "confirm", "authorize", "authenticate", "ensure")
_GENERIC_NOUNS = {"user", "data", "request", "response", "model", "command", "context", "string",
                  "error", "value", "input", "output", "handler", "server", "client", "config", "options"}


def _resource_cores(texts: list[str], min_core: int = 11) -> list[str]:
    """Distinctive resource identifiers (containing cookie/session/token/…), stripped of a
    leading lowercase verb, so a READER (getSessionCookie) and a PRODUCER (createSessionCookie)
    share the same core. Most-distinctive (longest) first."""
    cores: dict[str, int] = {}
    for t in texts:
        for m in _LONG_ID_RE.finditer(t or ""):
            ident = m.group(1)
            if not _RESOURCE_NOUN_RE.search(ident):
                continue
            core = re.sub(r"^[a-z][a-z]+", "", ident)  # drop a leading lowercase verb: setX -> X
            if core and core[:1].islower():
                core = core[:1].upper() + core[1:]
            if len(core) >= min_core:
                cores[core] = len(core)
    return [c for c, _ in sorted(cores.items(), key=lambda kv: -kv[1])][:6]


def collect_upstream_producers(repo_root: Path, changed_texts: list[str], touched_files: list[str],
                               max_files: int = 3, max_chars: int = 3000) -> list[dict[str, Any]]:
    """(v1.6-P1) Same-dir/near peers that MINT a distinctive resource the changed function
    READS — the upstream reachability the downstream primitives never walk to."""
    cores = _resource_cores(changed_texts)
    if not cores:
        return []
    pats = [(c, re.compile(re.escape(c))) for c in cores]
    touched_set = set(touched_files)
    dirs = {str(Path(t).parent) for t in touched_files}
    hits: list[tuple[int, int, str, str, str]] = []
    for path in iter_repo_code_files(repo_root):
        rel = relpath(path, repo_root)
        if rel in touched_set:
            continue
        text = read_text_safely(path, max_chars=120000)
        if not text:
            continue
        matched = [c for c, p in pats if p.search(text)]
        if not matched:
            continue
        same_dir = 0 if str(Path(rel).parent) in dirs else 1
        hits.append((same_dir, -max(len(c) for c in matched), rel, text, matched[0]))
    hits.sort(key=lambda h: (h[0], h[1], h[2]))
    out: list[dict[str, Any]] = []
    for _sd, _cl, rel, text, core in hits[:max_files]:
        lines = text.splitlines()
        idx = next((i for i, ln in enumerate(lines) if core in ln), 0)
        s, e = enclosing_function_span(lines, idx, Path(rel).suffix.lower())
        excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
        out.append({"path": rel, "resource": core, "excerpt": _clip(excerpt, max_chars)})
    return out


def _domain_nouns(texts: list[str], limit: int = 5) -> list[str]:
    nouns: dict[str, int] = {}
    for t in texts:
        for m in _LONG_ID_RE.finditer(t or ""):
            for hump in _PASCAL_HUMP_RE.findall(m.group(1)):
                if len(hump) >= 4 and hump.lower() not in _GENERIC_NOUNS:
                    nouns[hump] = nouns.get(hump, 0) + 1
    return [n for n, _ in sorted(nouns.items(), key=lambda kv: -kv[1])][:limit]


def collect_contrast_siblings(repo_root: Path, domain_texts: list[str], touched_files: list[str],
                              max_files: int = 3, max_chars: int = 3000) -> list[dict[str, Any]]:
    """(v1.6-P2) Same-dir peer functions that perform the SAME domain operation via a SAFE
    path (a verify/check/validate verb on the same domain noun) — the contrast that proves
    the changed sink skips a required step."""
    nouns = _domain_nouns(domain_texts)
    if not nouns:
        return []
    noun_alt = "|".join(re.escape(n) for n in nouns)
    verb_alt = "|".join(_SAFE_VERBS)
    def_re = re.compile(rf"(?:func|def|function|const|export)\s+(?:\([^)]*\)\s*)?"
                        rf"((?:{verb_alt})\w*(?:{noun_alt})\w*)", re.I)
    touched_set = set(touched_files)
    dirs = {str(Path(t).parent) for t in touched_files}
    out: list[dict[str, Any]] = []
    for path in iter_repo_code_files(repo_root):
        if len(out) >= max_files:
            break
        rel = relpath(path, repo_root)
        if rel in touched_set or str(Path(rel).parent) not in dirs:  # same-dir only (noise control)
            continue
        text = read_text_safely(path, max_chars=120000)
        if not text:
            continue
        m = def_re.search(text)
        if not m:
            continue
        lines = text.splitlines()
        idx = next((i for i, ln in enumerate(lines) if m.group(1) in ln), 0)
        s, e = enclosing_function_span(lines, idx, Path(rel).suffix.lower())
        excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
        out.append({"path": rel, "sibling": m.group(1), "excerpt": _clip(excerpt, max_chars)})
    return out


# ============================================================================
# v1.7 P3/P4/P5 -- three retrieval primitives that close the 10666 self-verify
# 3-hop gap, plus a dir-subtree scanner that fixes the v1.6-P12b blind spot
# (the contrast sibling internal/command/user_human_email.go::VerifyHumanEmail
# sat past iter_repo_code_files' 8000-file GLOBAL cap and was never scanned).
#   P3 collect_coemitter_siblings -> other emitters of the sink's distinctive
#      domain event (NewHumanEmailVerifiedEvent); the emitter that ALSO runs a
#      code/challenge (VerifyHumanEmail -> crypto.VerifyCode) is the contrast that
#      proves the changed path skips it. collect_verified_consumers -> downstream
#      readers of that event / verified flag (the trust sink; optional, gated).
#   P4 collect_upstream_callers -> the cross-PACKAGE handler that CALLS the changed
#      command fn and maps a request trust field into it (internal/api/grpc/user/v2
#      human.go: Verified = email.GetIsVerified()). Reverse-caller by changed
#      enclosing-fn name, scoped to api/handler subtrees, emitting the request
#      trust-field mapping segment (precision-first).
#   P5 expand_cross_file_callees -> a callee whose def is in ANOTHER file, resolved
#      via relative-import / same-dir sibling (29193 setSessionAndUpdateCookie body).
# All grep-static, seeded only from tokens already in the diff/callee excerpts.
# ============================================================================
_EVENT_SYMBOL_RE = re.compile(r"\bNew[A-Z][A-Za-z0-9]*(?:Event|Added|Changed|Removed|Verified|Deactivated|Written)\b")
_CHALLENGE_RE = re.compile(r"VerifyCode|verifyCode|CheckCode|checkCode|crypto\.Verify|\bOTP\b|Challenge|GenerateCode|\bVerify[A-Z]")
_API_PATH_RE = re.compile(r"(?:^|/)(?:api|grpc|handler|handlers|rest|endpoint|endpoints|controller|controllers|rpc|resolver|resolvers|route|routes|transport|server|gateway)(?:/|$)", re.I)
_VERIFIED_MAP_RE = re.compile(r"(?:Is|Get|Set|Has)?[A-Za-z]*Verified\b|\bVerified\s*[:=]|\bConfirmed\s*[:=]|GetIsVerified")
_CONSUMER_PATH_RE = re.compile(r"(?:^|/)(?:projection|projections|query|queries|read[_-]?model|readmodel|view|views|repository|repositories)(?:/|$)", re.I)


def iter_dir_subtree_files(repo_root: Path, dirs: set[str], limit: int = 1500) -> list[Path]:
    """Walk ONLY the given repo-relative directory subtrees, not the whole repo --
    fixes the v1.6-P12b bug where a same-package contrast sibling sat past
    iter_repo_code_files' 8000-file GLOBAL cap and was never reached."""
    roots: list[Path] = []
    seen_roots: set[Path] = set()
    for d in sorted(dirs):
        p = repo_root if (not d or d in (".", "/")) else (repo_root / d).resolve()
        try:
            p.relative_to(repo_root.resolve())
        except ValueError:
            continue
        if p.is_dir() and p not in seen_roots:
            seen_roots.add(p)
            roots.append(p)
    files: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        for path in sorted(root.rglob("*")):
            if len(files) >= limit:
                return files
            if not path.is_file() or path in seen:
                continue
            try:
                parts = set(path.relative_to(repo_root).parts)
            except ValueError:
                continue
            if parts & SKIP_REPO_DIRS or path.suffix.lower() not in CODE_EXTENSIONS:
                continue
            seen.add(path)
            files.append(path)
    return files


def _scan_files_for(repo_root: Path, path_ok, *, max_read: int = 600, max_walk: int = 60000):
    """rglob the repo, keep files whose RELPATH passes path_ok (a cheap string test, no
    read), read up to max_read of them. Bounded by the path filter + read/walk caps, so it
    is NOT subject to the 8000-file global blind spot of a blank walk."""
    read = 0
    walk = 0
    for path in repo_root.rglob("*"):
        if read >= max_read or walk >= max_walk:
            break
        walk += 1
        if not path.is_file():
            continue
        try:
            parts = set(path.relative_to(repo_root).parts)
        except ValueError:
            continue
        if parts & SKIP_REPO_DIRS or path.suffix.lower() not in CODE_EXTENSIONS:
            continue
        rel = relpath(path, repo_root)
        if not path_ok(rel):
            continue
        text = read_text_safely(path, max_chars=120000)
        if not text:
            continue
        read += 1
        yield rel, text


def _event_seeds(texts: list[str], limit: int = 4) -> list[str]:
    """Distinctive domain event symbols (New<Thing>Event / ...Verified...) found in the
    sink/callee excerpts -- the join key for co-emitters and consumers."""
    counts: dict[str, int] = {}
    for t in texts:
        for m in _EVENT_SYMBOL_RE.finditer(t or ""):
            counts[m.group(0)] = counts.get(m.group(0), 0) + 1
    return [e for e, _ in sorted(counts.items(), key=lambda kv: (-kv[1], -len(kv[0])))][:limit]


def collect_coemitter_siblings(repo_root: Path, sink_texts: list[str], touched_files: list[str],
                               max_files: int = 3, max_chars: int = 2600) -> list[dict[str, Any]]:
    """(v1.7-P3) Same-package functions (outside the diff) that emit the SAME distinctive
    domain event as the changed sink. The emitter that ALSO runs a code/challenge
    (VerifyHumanEmail -> crypto.VerifyCode) is the contrast proving the changed path skips
    it. Scans the touched-package subtree directly (not the 8000-capped global walk)."""
    events = _event_seeds(sink_texts)
    if not events:
        return []
    pats = [(e, re.compile(re.escape(e))) for e in events]
    touched_set = set(touched_files)
    dirs = {str(Path(t).parent) for t in touched_files}
    cands: list[dict[str, Any]] = []
    for path in iter_dir_subtree_files(repo_root, dirs):
        rel = relpath(path, repo_root)
        if rel in touched_set:
            continue
        text = read_text_safely(path, max_chars=150000)
        if not text:
            continue
        ev = next((e for e, p in pats if p.search(text)), None)
        if not ev:
            continue
        lines = text.splitlines()
        idx = next((i for i, ln in enumerate(lines) if ev in ln), 0)
        s, e = enclosing_function_span(lines, idx, Path(rel).suffix.lower())
        body = "\n".join(lines[s:e + 1])
        excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
        cands.append({"path": rel, "event": ev,
                      "emitter": _header_function_name(lines[s]) if 0 <= s < len(lines) else None,
                      "has_challenge": bool(_CHALLENGE_RE.search(body)),
                      "excerpt": _clip(excerpt, max_chars)})
    # the challenge-bearing sibling (the decisive contrast) first, so a cap never drops it
    cands.sort(key=lambda c: (not c["has_challenge"], c["path"]))
    return cands[:max_files]


def collect_verified_consumers(repo_root: Path, sink_texts: list[str], touched_files: list[str],
                               max_files: int = 2, max_chars: int = 2400) -> list[dict[str, Any]]:
    """(v1.7-P3b) Downstream readers/reducers of the changed event (projection/query/read-model
    layer) -- the trust sink that makes an unproven 'verified' flag matter. Optional; tightly
    capped; gated by _INCLUDE_VERIFIED_CONSUMERS."""
    events = _event_seeds(sink_texts)
    if not events:
        return []
    pats = [re.compile(re.escape(e)) for e in events]
    touched_set = set(touched_files)
    out: list[dict[str, Any]] = []
    for rel, text in _scan_files_for(
            repo_root, lambda r: bool(_CONSUMER_PATH_RE.search(r)) and r not in touched_set, max_read=400):
        if not any(p.search(text) for p in pats):
            continue
        lines = text.splitlines()
        ev = next((e for e in events if e in text), events[0])
        idx = next((i for i, ln in enumerate(lines) if ev in ln), 0)
        s, e = enclosing_function_span(lines, idx, Path(rel).suffix.lower())
        excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
        out.append({"path": rel, "event": ev, "excerpt": _clip(excerpt, max_chars)})
        if len(out) >= max_files:
            break
    return out


def collect_upstream_callers(repo_root: Path, caller_names: list[str], touched_files: list[str],
                             max_files: int = 2, max_chars: int = 2600) -> list[dict[str, Any]]:
    """(v1.7-P4) The cross-PACKAGE handler that CALLS a changed command function and maps a
    request trust field into it -- the upstream reachability proving an attacker can set the
    'verified' flag from the request (internal/api/grpc/user/v2/human.go:
    Verified = email.GetIsVerified()). Reverse-caller by changed enclosing-fn name, scoped to
    api/handler subtrees; emits the call-site fn + the request trust-field mapping segment."""
    names = [n for n in caller_names if len(n) >= 6 and n.lower() not in _GENERIC_NOUNS]
    if not names:
        return []
    call_pats = [(n, re.compile(rf"(?:\.|\b){re.escape(n)}\s*\(")) for n in names]
    touched_set = set(touched_files)
    affinity = _path_affinity_tokens(touched_files)

    def path_ok(rel: str) -> bool:
        return bool(_API_PATH_RE.search(rel)) and rel not in touched_set

    cands: list[tuple[int, str, str, str]] = []
    for rel, text in _scan_files_for(repo_root, path_ok, max_read=800):
        nm = next((n for n, p in call_pats if p.search(text)), None)
        if not nm:
            continue
        aff = 0 if (set(re.split(r"[\W_]+", rel.lower())) & affinity) else 1
        cands.append((aff, rel, text, nm))
    cands.sort(key=lambda c: (c[0], c[1]))
    out: list[dict[str, Any]] = []
    for _aff, rel, text, nm in cands[:max_files]:
        lines = text.splitlines()
        suffix = Path(rel).suffix.lower()
        call_pat = re.compile(rf"(?:\.|\b){re.escape(nm)}\s*\(")
        spans: list[tuple[int, int]] = []
        cidx = next((i for i, ln in enumerate(lines) if call_pat.search(ln)), None)
        if cidx is not None:
            spans.append(enclosing_function_span(lines, cidx, suffix))
        for i, ln in enumerate(lines):
            if _VERIFIED_MAP_RE.search(ln):
                s, e = enclosing_function_span(lines, i, suffix)
                if not any(s <= b and a <= e for a, b in spans):
                    spans.append((s, e))
                if len(spans) >= 2:
                    break
        spans = sorted(spans)[:2]
        if not spans:
            continue
        chunks: list[str] = []
        for k, (s, e) in enumerate(spans):
            if k:
                chunks.append("...")
            chunks.extend(f"{i + 1}: {lines[i]}" for i in range(s, e + 1))
        out.append({"path": rel, "caller": nm, "excerpt": _clip("\n".join(chunks), max_chars)})
    return out


def expand_cross_file_callees(repo_root: Path, path: Path, line_numbers: list[int],
                              max_callees: int = 3, max_chars: int = 2600) -> list[dict[str, Any]]:
    """(v1.7-P5) Like expand_same_file_callees but for a callee whose definition lives in
    ANOTHER file, resolved via relative-import / same-dir sibling (29193
    setSessionAndUpdateCookie body). 1-hop, proximity-ranked, structural."""
    text = read_text_safely(path, max_chars=250000)
    if not text:
        return []
    lines = text.splitlines()
    suffix = path.suffix.lower()
    changed_idx = sorted(set(n - 1 for n in line_numbers if n > 0))
    changed_spans = [enclosing_function_span(lines, ci, suffix) for ci in changed_idx]
    if not changed_spans:
        return []
    called: dict[str, dict[str, Any]] = {}
    order = 0
    for s, e in changed_spans:
        for i in range(s, min(e + 1, len(lines))):
            for m in _CALL_RE.finditer(lines[i]):
                nm = m.group(1)
                if len(nm) < 4 or nm in _CALL_STOP:
                    continue
                rec = called.get(nm)
                if rec is None:
                    called[nm] = {"order": order, "sites": [i]}
                    order += 1
                else:
                    rec["sites"].append(i)
    external = [nm for nm in called if _find_callee_def_span(lines, nm, suffix, changed_spans) is None]
    if not external:
        return []
    search_files: list[Path] = list(resolve_relative_imports(path, repo_root))
    try:
        for sib in sorted(path.parent.iterdir()):
            if sib.is_file() and sib.suffix.lower() in CODE_EXTENSIONS and sib != path:
                search_files.append(sib)
    except OSError:
        pass
    seen: set[Path] = set()
    uniq_files: list[Path] = []
    for f in search_files:
        if f not in seen and f.is_file():
            seen.add(f)
            uniq_files.append(f)

    def proximity(rec: dict[str, Any]) -> int:
        return min(min(abs(c - d) for d in changed_idx) for c in rec["sites"]) if changed_idx else 0

    out: list[dict[str, Any]] = []
    for nm in sorted(external, key=lambda n: (proximity(called[n]), called[n]["order"])):
        if len(out) >= max_callees:
            break
        for f in uniq_files:
            ftext = read_text_safely(f, max_chars=200000)
            if not ftext:
                continue
            flines = ftext.splitlines()
            span = _find_callee_def_span(flines, nm, f.suffix.lower(), [])
            if span:
                s, e = span
                excerpt = "\n".join(f"{i + 1}: {flines[i]}" for i in range(s, e + 1))
                out.append({"path": relpath(f, repo_root), "callee": nm,
                            "excerpt": _clip(excerpt, max_chars),
                            "call_proximity": proximity(called[nm])})
                break
    return out


def rank_caller_names_by_verified_sink(repo_root: Path, changed_names: list[str],
                                       verified_callees: set[str], touched_files: list[str]) -> list[str]:
    """(v1.8-P4t) Order the changed enclosing-fn names so those whose body CALLS a verified/trust
    event-emitting callee (ChangeUserHuman -> changeUserEmail -> NewHumanEmailVerifiedEvent) come
    FIRST. The upstream 'source' evidence (the request trust-field mapping on the UPDATE path) hangs
    off THAT function; without this, P4 keys on a decoy sibling (AddUserHuman) merely because it
    leads the diff, and retrieves the wrong (ADD) handler path -> Stage 4 sees source=false."""
    verified_callees = {vc for vc in verified_callees if vc}
    if not verified_callees or len(changed_names) <= 1:
        return changed_names
    call_res = [re.compile(rf"\b{re.escape(vc)}\s*\(") for vc in verified_callees]
    def calls_verified(name: str) -> bool:
        for rel in touched_files[:24]:
            p = repo_root / rel
            if not p.is_file():
                continue
            text = read_text_safely(p, max_chars=250000)
            if not text:
                continue
            lines = text.splitlines()
            for i, ln in enumerate(lines):
                if _header_function_name(ln) == name:
                    s, e = enclosing_function_span(lines, i, p.suffix.lower())
                    body = "\n".join(lines[s:e + 1])
                    if any(r.search(body) for r in call_res):
                        return True
        return False
    idx = {n: i for i, n in enumerate(changed_names)}
    return sorted(changed_names, key=lambda n: (not calls_verified(n), idx[n]))


def collect_stage2_consumer_flow_evidence(
    repo_root: Path,
    changed_names: list[str],
    upstream_callers: list[dict[str, Any]],
    touched_files: list[str],
    known_callees: set[str] | None = None,
    max_callees: int = 4,
    max_chars: int = 2600,
) -> list[dict[str, Any]]:
    """Build strict consumer-flow evidence for Stage 2 repository fetch.

    The fix4 collector recognizes:

    ``changed source -> local binding -> unchanged variable -> callee argument``

    This combined runner deliberately fails closed on reassignment,
    intervening control-flow, non-production files, symlinks, repo escapes,
    and ambiguous same-name definitions.  Each accepted record keeps both the
    consumer callsite and the unique callee definition so Stage 2 can audit
    the edge instead of trusting a definition-body substring.
    """

    names = [
        name
        for name in (changed_names or [])
        if len(name) >= 5 and name.lower() not in _GENERIC_NOUNS
    ]
    if not names or not upstream_callers:
        return []

    source_patterns = [
        (
            name,
            re.compile(r"(?:\.|\b)" + re.escape(name) + r"\s*\("),
        )
        for name in names
    ]
    bind_pairs: dict[
        str,
        tuple["re.Pattern[str]", "re.Pattern[str]"],
    ] = {}
    for name in names:
        escaped = re.escape(name)
        destructuring = re.compile(
            r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?"
            r"(?:[\w.]+\.)?"
            + escaped
            + r"\s*\("
        )
        simple = re.compile(
            r"(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?"
            r"(?:[\w.]+\.)?"
            + escaped
            + r"\s*\("
            r"|(?<![.\w])(\w+)\s*:?=\s*(?:await\s+)?(?:[\w.]+\.)?"
            + escaped
            + r"\s*\("
        )
        bind_pairs[name] = (destructuring, simple)

    def bound_vars(text: str, source_name: str) -> set[str]:
        out: set[str] = set()
        destructuring, simple = bind_pairs[source_name]
        for match in destructuring.finditer(text):
            for part in match.group(1).split(","):
                part = part.strip()
                if not part:
                    continue
                alias = part.split(":")[-1] if ":" in part else part
                alias = re.sub(r"[^\w].*$", "", alias.strip())
                if (
                    alias
                    and len(alias) >= 2
                    and alias.lower() not in _GENERIC_NOUNS
                ):
                    out.add(alias)
        for match in simple.finditer(text):
            variable = match.group(1) or match.group(2)
            if (
                variable
                and len(variable) >= 2
                and variable.lower() not in _GENERIC_NOUNS
            ):
                out.add(variable)
        return out

    def argument_region(chunk: str, open_index: int) -> str:
        depth = 0
        buffer: list[str] = []
        for index in range(open_index, min(len(chunk), open_index + 4000)):
            char = chunk[index]
            if char == "(":
                depth += 1
                if depth == 1:
                    continue
            elif char == ")":
                depth -= 1
                if depth == 0:
                    break
            if depth >= 1:
                buffer.append(char)
        return "".join(buffer)

    def mask_js_non_code(text: str) -> str:
        """Replace JS/TS strings and comments with spaces, preserving offsets."""

        masked = list(text)
        index = 0
        state: str | None = None
        quote = ""
        while index < len(text):
            if state == "line_comment":
                if text[index] == "\n":
                    state = None
                else:
                    masked[index] = " "
                index += 1
                continue
            if state == "block_comment":
                masked[index] = " "
                if text.startswith("*/", index):
                    if index + 1 < len(masked):
                        masked[index + 1] = " "
                    state = None
                    index += 2
                else:
                    index += 1
                continue
            if state == "string":
                masked[index] = " "
                if text[index] == "\\":
                    if index + 1 < len(masked):
                        masked[index + 1] = " "
                    index += 2
                    continue
                if text[index] == quote:
                    state = None
                index += 1
                continue
            if text.startswith("//", index):
                masked[index] = masked[index + 1] = " "
                state = "line_comment"
                index += 2
                continue
            if text.startswith("/*", index):
                masked[index] = masked[index + 1] = " "
                state = "block_comment"
                index += 2
                continue
            if text[index] == "/":
                previous = index - 1
                while previous >= 0 and text[previous].isspace():
                    previous -= 1
                previous_char = text[previous] if previous >= 0 else ""
                if previous < 0 or previous_char in "([{:;,=!?&|+-*%^~<>":
                    end = index + 1
                    in_class = False
                    escaped = False
                    while end < len(text):
                        char = text[end]
                        if char == "\n":
                            break
                        if escaped:
                            escaped = False
                        elif char == "\\":
                            escaped = True
                        elif char == "[":
                            in_class = True
                        elif char == "]":
                            in_class = False
                        elif char == "/" and not in_class:
                            end += 1
                            while (
                                end < len(text)
                                and text[end].isalpha()
                            ):
                                end += 1
                            for offset in range(index, end):
                                masked[offset] = " "
                            index = end
                            break
                        end += 1
                    if index == end:
                        continue
            if text[index] in {'"', "'", "`"}:
                quote = text[index]
                masked[index] = " "
                state = "string"
                index += 1
                continue
            index += 1
        return "".join(masked)

    def argument_uses_local_variable(
        arguments: str,
        variable: str,
    ) -> bool:
        code = mask_js_non_code(arguments)
        pattern = re.compile(
            r"(?<![.\w])"
            + re.escape(variable)
            + r"\b(?!\s*:)"
        )
        return bool(pattern.search(code))

    def variable_reassigned(
        body: list[str],
        source_index: int,
        call_index: int,
        call_offset: int,
        variable: str,
    ) -> bool:
        between = list(body[source_index + 1 : call_index])
        if call_index < len(body):
            between.append(body[call_index][:call_offset])
        text = "\n".join(between)
        target = (
            r"\b"
            + re.escape(variable)
            + r"\b(?:\s*(?:\.\s*[A-Za-z_]\w*|\[[^\]]+\]))*"
        )
        mutation = re.compile(
            r"(?:"
            + target
            + r"\s*(?:\+\+|--|(?:\?\?|\|\||&&|<<|>>|"
            r"[+\-*/%&|^])?=(?!=|>))|(?:\+\+|--)\s*"
            + target
            + r"|\bdelete\s+"
            + target
            + r")"
        )
        shadowing = re.compile(
            r"\b(?:const|let|var|function|class)\s+"
            + re.escape(variable)
            + r"\b"
        )
        parameter_shadowing = re.compile(
            r"(?:function\b[^(]*\([^)]*\b"
            + re.escape(variable)
            + r"\b[^)]*\)|(?:\([^)]*\b"
            + re.escape(variable)
            + r"\b[^)]*\)|\b"
            + re.escape(variable)
            + r"\b)\s*=>)"
        )
        return bool(
            mutation.search(text)
            or shadowing.search(text)
            or parameter_shadowing.search(text)
        )

    def control_flow_between(
        body: list[str],
        source_index: int,
        call_index: int,
    ) -> bool:
        if call_index <= source_index:
            return call_index < source_index
        text = "\n".join(body[source_index + 1 : call_index])
        return bool(
            re.search(
                r"\b(?:if|else|switch|case|for|while|do|try|catch|finally|"
                r"return|throw|break|continue|function|class)\b|=>",
                text,
            )
        )

    def strict_definition_spans(
        lines: list[str],
        callee_name: str,
        suffix: str,
    ) -> list[tuple[int, int]]:
        """Find actual definitions, never a bare call expression.

        The fix4 flow detector currently recognizes JS/TS bindings. Definition
        resolution therefore stays intentionally narrow for JS/TS, with small
        exact fallbacks for Python and Go. Unsupported forms fail closed.
        """

        escaped = re.escape(callee_name)
        patterns: list[re.Pattern[str]]
        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            patterns = [
                re.compile(
                    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?"
                    r"function\s+"
                    + escaped
                    + r"(?:\s*<[^>{}]+>)?\s*\("
                ),
                re.compile(
                    r"^\s*(?:export\s+)?(?:const|let|var)\s+"
                    + escaped
                    + r"\s*=\s*(?:async\s+)?(?:function\s*)?\("
                ),
            ]
        elif suffix == ".py":
            patterns = [
                re.compile(
                    r"^\s*(?:async\s+)?def\s+" + escaped + r"\s*\("
                )
            ]
        elif suffix == ".go":
            patterns = [
                re.compile(
                    r"^\s*func\s+(?:\([^)]*\)\s*)?"
                    + escaped
                    + r"\s*\("
                )
            ]
        else:
            return []

        original_text = "\n".join(lines)
        masked_text = mask_js_non_code(original_text)
        code_lines = masked_text.splitlines()

        def js_definition_span(start_line: int) -> tuple[int, int] | None:
            line_offsets: list[int] = [0]
            for match in re.finditer("\n", masked_text):
                line_offsets.append(match.end())
            if start_line >= len(line_offsets):
                return None
            start_offset = line_offsets[start_line]
            open_paren = masked_text.find("(", start_offset)
            if open_paren < 0:
                return None
            paren_depth = 0
            close_paren = None
            for offset in range(open_paren, len(masked_text)):
                char = masked_text[offset]
                if char == "(":
                    paren_depth += 1
                elif char == ")":
                    paren_depth -= 1
                    if paren_depth == 0:
                        close_paren = offset
                        break
            if close_paren is None:
                return None
            cursor = close_paren + 1
            while (
                cursor < len(masked_text)
                and masked_text[cursor].isspace()
            ):
                cursor += 1
            if masked_text.startswith("=>", cursor):
                cursor += 2
                while (
                    cursor < len(masked_text)
                    and masked_text[cursor].isspace()
                ):
                    cursor += 1
            elif (
                cursor < len(masked_text)
                and masked_text[cursor] == ":"
            ):
                cursor += 1
                while (
                    cursor < len(masked_text)
                    and masked_text[cursor].isspace()
                ):
                    cursor += 1
                # Object-shaped return annotations need a real parser to
                # distinguish their brace from the function body.
                if (
                    cursor < len(masked_text)
                    and masked_text[cursor] == "{"
                ):
                    return None
                semicolon = masked_text.find(";", cursor)
                body_candidate = masked_text.find("{", cursor)
                if (
                    semicolon >= 0
                    and (
                        body_candidate < 0
                        or semicolon < body_candidate
                    )
                ):
                    return None
                cursor = body_candidate
            if (
                cursor >= len(masked_text)
                or masked_text[cursor] != "{"
            ):
                return None
            body_open = cursor
            brace_depth = 0
            body_close = None
            for offset in range(body_open, len(masked_text)):
                char = masked_text[offset]
                if char == "{":
                    brace_depth += 1
                elif char == "}":
                    brace_depth -= 1
                    if brace_depth == 0:
                        body_close = offset
                        break
            if body_close is None:
                return None
            end_line = masked_text.count("\n", 0, body_close + 1)
            return start_line, end_line

        spans: list[tuple[int, int]] = []
        seen: set[tuple[int, int]] = set()
        for index, line in enumerate(code_lines):
            if not any(pattern.search(line) for pattern in patterns):
                continue
            span = (
                js_definition_span(index)
                if suffix
                in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
                else enclosing_function_span(lines, index, suffix)
            )
            if span is None:
                continue
            if span not in seen:
                seen.add(span)
                spans.append(span)
        return spans

    def imported_modules_for_callee(
        consumer_text: str,
        callee_name: str,
    ) -> list[str]:
        modules: list[str] = []
        for match in re.finditer(
            r"\bimport\s*\{(?P<names>[^}]*)\}\s*from\s*"
            r"[\"'](?P<module>[^\"']+)[\"']",
            consumer_text,
            re.DOTALL,
        ):
            for item in match.group("names").split(","):
                parts = [
                    part.strip()
                    for part in re.split(r"\s+as\s+", item.strip())
                    if part.strip()
                ]
                if parts and parts[-1] == callee_name:
                    modules.append(match.group("module"))
        for match in re.finditer(
            r"\bimport\s+(?P<local>[A-Za-z_]\w*)\s+from\s*"
            r"[\"'](?P<module>[^\"']+)[\"']",
            consumer_text,
        ):
            if match.group("local") == callee_name:
                modules.append(match.group("module"))
        return _ordered_unique(modules)

    def module_file_candidates(base: Path) -> list[Path]:
        candidates: list[Path] = []
        if base.suffix.lower() in CODE_EXTENSIONS:
            candidates.append(base)
        else:
            for extension in (
                ".ts",
                ".tsx",
                ".js",
                ".jsx",
                ".mjs",
                ".cjs",
            ):
                candidates.append(base.with_suffix(extension))
                candidates.append(base / ("index" + extension))
        return candidates

    def normalize_jsonc(text: str) -> str:
        """Remove JSONC comments/trailing commas without touching strings.

        TypeScript path aliases and include globs commonly contain ``/*`` or
        ``*/`` as ordinary string content (for example ``@/*`` and
        ``**/*.ts``).  Regex comment stripping corrupts those tsconfig files,
        so this scanner only treats comment markers as syntax outside quoted
        JSON strings.
        """

        chars = list(text)
        index = 0
        in_string = False
        escaped = False
        while index < len(chars):
            char = chars[index]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                index += 1
                continue
            if char == '"':
                in_string = True
                index += 1
                continue
            if index + 1 < len(chars) and char == "/" and chars[index + 1] == "/":
                chars[index] = chars[index + 1] = " "
                index += 2
                while index < len(chars) and chars[index] not in "\r\n":
                    chars[index] = " "
                    index += 1
                continue
            if index + 1 < len(chars) and char == "/" and chars[index + 1] == "*":
                chars[index] = chars[index + 1] = " "
                index += 2
                while index < len(chars):
                    if (
                        index + 1 < len(chars)
                        and chars[index] == "*"
                        and chars[index + 1] == "/"
                    ):
                        chars[index] = chars[index + 1] = " "
                        index += 2
                        break
                    if chars[index] not in "\r\n":
                        chars[index] = " "
                    index += 1
                continue
            index += 1

        # JSONC permits trailing commas. Remove them only outside strings.
        index = 0
        in_string = False
        escaped = False
        while index < len(chars):
            char = chars[index]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                index += 1
                continue
            if char == '"':
                in_string = True
                index += 1
                continue
            if char == ",":
                lookahead = index + 1
                while (
                    lookahead < len(chars)
                    and chars[lookahead].isspace()
                ):
                    lookahead += 1
                if (
                    lookahead < len(chars)
                    and chars[lookahead] in "}]"
                ):
                    chars[index] = " "
            index += 1
        return "".join(chars)

    def nearest_tsconfig(start: Path) -> tuple[Path, dict[str, Any]] | None:
        root = repo_root.resolve()
        current = start.resolve()
        while True:
            try:
                current.relative_to(root)
            except ValueError:
                return None
            config_path = current / "tsconfig.json"
            if config_path.is_file() and not config_path.is_symlink():
                try:
                    raw = read_text_safely(config_path, max_chars=100000)
                    parsed = json.loads(normalize_jsonc(raw))
                except (OSError, json.JSONDecodeError):
                    return None
                if isinstance(parsed, dict):
                    return config_path, parsed
                return None
            if current == root:
                return None
            current = current.parent

    def resolve_imported_definition_files(
        consumer_file: Path,
        consumer_text: str,
        callee_name: str,
    ) -> list[Path]:
        modules = imported_modules_for_callee(
            consumer_text,
            callee_name,
        )
        if len(modules) != 1:
            return []
        module = modules[0]
        bases: list[Path] = []
        if module.startswith("."):
            bases.append(consumer_file.parent / module)
        else:
            config_record = nearest_tsconfig(consumer_file.parent)
            if config_record is None:
                return []
            config_path, config = config_record
            compiler = config.get("compilerOptions")
            if not isinstance(compiler, dict):
                return []
            base_url = str(compiler.get("baseUrl") or ".")
            paths = compiler.get("paths")
            if not isinstance(paths, dict):
                return []
            for alias, targets in paths.items():
                if not isinstance(alias, str) or not isinstance(targets, list):
                    continue
                wildcard = None
                if "*" in alias:
                    prefix, suffix = alias.split("*", 1)
                    if not (
                        module.startswith(prefix)
                        and module.endswith(suffix)
                    ):
                        continue
                    wildcard = module[
                        len(prefix) : len(module) - len(suffix)
                        if suffix
                        else None
                    ]
                elif alias != module:
                    continue
                for target_pattern in targets:
                    if not isinstance(target_pattern, str):
                        continue
                    target = (
                        target_pattern.replace("*", wildcard)
                        if wildcard is not None
                        else target_pattern
                    )
                    bases.append(
                        config_path.parent / base_url / target
                    )

        resolved: list[Path] = []
        seen: set[Path] = set()
        for base in bases:
            for candidate in module_file_candidates(base):
                if not _is_stage2_production_code_file(
                    candidate,
                    repo_root,
                ):
                    continue
                path = candidate.resolve()
                if path not in seen:
                    seen.add(path)
                    resolved.append(path)
        return resolved

    known = set(known_callees or [])
    touched_set = set(touched_files or [])
    targets: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str]] = set()

    for record in (upstream_callers or [])[:3]:
        relative = record.get("path") if isinstance(record, dict) else None
        if not relative:
            continue
        consumer_file = repo_root / relative
        if not _is_stage2_production_code_file(
            consumer_file,
            repo_root,
        ):
            continue
        text = read_text_safely(consumer_file, max_chars=250000)
        if not text:
            continue
        lines = text.splitlines()
        code_lines = mask_js_non_code(text).splitlines()
        if len(code_lines) != len(lines):
            continue
        suffix = consumer_file.suffix.lower()
        for line_index, line in enumerate(code_lines):
            source_name = next(
                (
                    name
                    for name, pattern in source_patterns
                    if pattern.search(line)
                ),
                None,
            )
            if not source_name:
                continue
            start, end = enclosing_function_span(
                code_lines,
                line_index,
                suffix,
            )
            body = code_lines[start : end + 1]
            original_body = lines[start : end + 1]
            source_body_index = line_index - start
            binding_chunk = "\n".join(
                body[
                    source_body_index : min(
                        len(body),
                        source_body_index + 8,
                    )
                ]
            )
            tainted_vars = bound_vars(binding_chunk, source_name)
            if not tainted_vars:
                continue
            enclosing_name = _header_function_name(body[0]) if body else None
            for body_index in range(source_body_index, len(body)):
                for match in _CALL_RE.finditer(body[body_index]):
                    callee_name = match.group(1)
                    edge_key = (
                        relpath(consumer_file, repo_root),
                        callee_name,
                    )
                    if (
                        len(callee_name) < 4
                        or callee_name in _CALL_STOP
                        or callee_name in names
                        or edge_key in seen_edges
                        or callee_name == enclosing_name
                    ):
                        continue
                    chunk = "\n".join(body[body_index : body_index + 8])
                    arguments = argument_region(chunk, match.end() - 1)
                    consumed_vars = {
                        variable
                        for variable in tainted_vars
                        if argument_uses_local_variable(
                            arguments,
                            variable,
                        )
                    }
                    if not consumed_vars:
                        continue
                    if control_flow_between(
                        body,
                        source_body_index,
                        body_index,
                    ):
                        continue
                    call_prefix = body[body_index][: match.start()]
                    if re.search(
                        r"\b(?:function|class)\b|=>|"
                        r"\b(?:return|throw|break|continue)\b\s*;",
                        call_prefix,
                    ):
                        continue
                    method_shadow = re.compile(
                        r"^\s*(?:async\s+)?[A-Za-z_]\w*\s*\([^)]*\b(?:"
                        + "|".join(
                            re.escape(variable)
                            for variable in consumed_vars
                        )
                        + r")\b[^)]*\)\s*\{"
                    )
                    if any(
                        method_shadow.search(line)
                        for line in body[
                            source_body_index + 1 : body_index + 1
                        ]
                    ):
                        continue
                    live_vars = {
                        variable
                        for variable in consumed_vars
                        if not variable_reassigned(
                            body,
                            source_body_index,
                            body_index,
                            match.start(),
                            variable,
                        )
                    }
                    if not live_vars:
                        continue
                    callsite_start = max(0, source_body_index - 1)
                    callsite_end = min(len(body), body_index + 3)
                    callsite_excerpt = "\n".join(
                        f"{start + index + 1}: {original_body[index]}"
                        for index in range(callsite_start, callsite_end)
                    )
                    seen_edges.add(edge_key)
                    targets.append(
                        {
                            "callee": callee_name,
                            "consumer_file": consumer_file,
                            "source_symbol": source_name,
                            "bound_variables": sorted(live_vars),
                            "callsite_line": start + body_index + 1,
                            "callsite_excerpt": callsite_excerpt,
                        }
                    )

    if not targets:
        return []

    out: list[dict[str, Any]] = []
    for target in targets:
        if len(out) >= max_callees:
            break
        callee_name = str(target["callee"])
        consumer_file = Path(target["consumer_file"])
        if callee_name in known:
            continue

        consumer_text = read_text_safely(
            consumer_file,
            max_chars=250000,
        )
        search_files = resolve_imported_definition_files(
            consumer_file,
            consumer_text,
            callee_name,
        )
        if len(search_files) != 1:
            continue

        seen_files: set[Path] = set()
        definition_matches: list[dict[str, Any]] = []
        for path in search_files:
            if not _is_stage2_production_code_file(path, repo_root):
                continue
            resolved_path = path.resolve()
            if resolved_path in seen_files:
                continue
            seen_files.add(resolved_path)
            relative_path = relpath(path, repo_root)
            if relative_path in touched_set:
                continue
            file_text = read_text_safely(path, max_chars=200000)
            if not file_text:
                continue
            file_lines = file_text.splitlines()
            spans = strict_definition_spans(
                file_lines,
                callee_name,
                path.suffix.lower(),
            )
            for span in spans:
                start, end = span
                excerpt = "\n".join(
                    f"{index + 1}: {file_lines[index]}"
                    for index in range(start, end + 1)
                )
                definition_matches.append(
                    {
                        "path": relative_path,
                        "definition_line": start + 1,
                        "definition_excerpt": excerpt,
                    }
                )
        # A wrong same-name definition is worse than an unresolved edge.
        if len(definition_matches) != 1:
            continue

        definition = definition_matches[0]
        callsite_excerpt = _clip(
            str(target["callsite_excerpt"]),
            min(1100, max_chars // 2),
        )
        definition_excerpt = _clip(
            str(definition["definition_excerpt"]),
            max(900, max_chars - len(callsite_excerpt) - 160),
        )
        evidence_bundle = (
            "[consumer callsite]\n"
            + callsite_excerpt
            + "\n[callee definition: "
            + str(definition["path"])
            + "]\n"
            + definition_excerpt
        )
        out.append(
            {
                "from": relpath(consumer_file, repo_root),
                "path": definition["path"],
                "callee": callee_name,
                "source_symbol": target["source_symbol"],
                "bound_variables": target["bound_variables"],
                "callsite_line": target["callsite_line"],
                "callsite_excerpt": callsite_excerpt,
                "definition_line": definition["definition_line"],
                "definition_excerpt": definition_excerpt,
                "flow_confidence": "bounded_lexical_no_reassignment",
                "relation": "consumer_bound_value_to_callee_definition",
                "excerpt": _clip(evidence_bundle, max_chars),
            }
        )
    return out


def collect_consumer_callees(
    repo_root: Path,
    changed_names: list[str],
    upstream_callers: list[dict[str, Any]],
    touched_files: list[str],
    known_callees: set[str] | None = None,
    max_callees: int = 4,
    max_chars: int = 2600,
) -> list[dict[str, Any]]:
    """Original fix4/v1.9 consumer-callee collector."""

    names = [
        name
        for name in (changed_names or [])
        if len(name) >= 5 and name.lower() not in _GENERIC_NOUNS
    ]
    if not names or not upstream_callers:
        return []
    source_patterns = [
        re.compile(r"(?:\.|\b)" + re.escape(name) + r"\s*\(")
        for name in names
    ]
    bind_pairs: list[
        tuple["re.Pattern[str]", "re.Pattern[str]"]
    ] = []
    for name in names:
        escaped = re.escape(name)
        destructuring = re.compile(
            r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?"
            r"(?:[\w.]+\.)?"
            + escaped
            + r"\s*\("
        )
        simple = re.compile(
            r"(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?"
            r"(?:[\w.]+\.)?"
            + escaped
            + r"\s*\("
            r"|(\w+)\s*:?=\s*(?:await\s+)?(?:[\w.]+\.)?"
            + escaped
            + r"\s*\("
        )
        bind_pairs.append((destructuring, simple))

    def bound_variables(line: str) -> set[str]:
        result: set[str] = set()
        for destructuring, simple in bind_pairs:
            for match in destructuring.finditer(line):
                for part in match.group(1).split(","):
                    part = part.strip()
                    if not part:
                        continue
                    alias = part.split(":")[-1] if ":" in part else part
                    alias = re.sub(r"[^\w].*$", "", alias.strip())
                    if (
                        alias
                        and len(alias) >= 2
                        and alias.lower() not in _GENERIC_NOUNS
                    ):
                        result.add(alias)
            for match in simple.finditer(line):
                value = match.group(1) or match.group(2)
                if (
                    value
                    and len(value) >= 2
                    and value.lower() not in _GENERIC_NOUNS
                ):
                    result.add(value)
        return result

    def argument_region(chunk: str, open_index: int) -> str:
        depth = 0
        buffer: list[str] = []
        for index in range(
            open_index,
            min(len(chunk), open_index + 4000),
        ):
            character = chunk[index]
            if character == "(":
                depth += 1
                if depth == 1:
                    continue
            elif character == ")":
                depth -= 1
                if depth == 0:
                    break
            if depth >= 1:
                buffer.append(character)
        return "".join(buffer)

    known = set(known_callees or [])
    touched_set = set(touched_files or [])
    targets: list[tuple[str, Path]] = []
    seen_callees: set[str] = set()

    for record in (upstream_callers or [])[:3]:
        relative = record.get("path") if isinstance(record, dict) else None
        if not relative:
            continue
        consumer_file = repo_root / relative
        if not consumer_file.is_file():
            continue
        text = read_text_safely(consumer_file, max_chars=250000)
        if not text:
            continue
        lines = text.splitlines()
        suffix = consumer_file.suffix.lower()
        for line_index, line in enumerate(lines):
            if not any(pattern.search(line) for pattern in source_patterns):
                continue
            start, end = enclosing_function_span(
                lines,
                line_index,
                suffix,
            )
            body = lines[start : end + 1]
            tainted_variables: set[str] = set()
            for body_line in body:
                tainted_variables |= bound_variables(body_line)
            if not tainted_variables:
                continue
            enclosing_name = (
                _header_function_name(body[0]) if body else None
            )
            variable_patterns = [
                re.compile(r"\b" + re.escape(value) + r"\b")
                for value in tainted_variables
            ]
            for body_index in range(len(body)):
                for match in _CALL_RE.finditer(body[body_index]):
                    callee_name = match.group(1)
                    if (
                        len(callee_name) < 4
                        or callee_name in _CALL_STOP
                        or callee_name in names
                        or callee_name in seen_callees
                        or callee_name == enclosing_name
                    ):
                        continue
                    chunk = "\n".join(body[body_index : body_index + 8])
                    arguments = argument_region(chunk, match.end() - 1)
                    if not any(
                        pattern.search(arguments)
                        for pattern in variable_patterns
                    ):
                        continue
                    seen_callees.add(callee_name)
                    targets.append((callee_name, consumer_file))
    if not targets:
        return []

    output: list[dict[str, Any]] = []
    for callee_name, consumer_file in targets:
        if len(output) >= max_callees:
            break
        if callee_name in known:
            continue
        search_files = list(
            resolve_relative_imports(consumer_file, repo_root)
        )
        try:
            for sibling in sorted(consumer_file.parent.iterdir()):
                if (
                    sibling.is_file()
                    and sibling.suffix.lower() in CODE_EXTENSIONS
                    and sibling != consumer_file
                ):
                    search_files.append(sibling)
        except OSError:
            pass
        for touched_file in touched_files or []:
            touched_directory = (repo_root / touched_file).parent
            try:
                for sibling in sorted(touched_directory.iterdir()):
                    if (
                        sibling.is_file()
                        and sibling.suffix.lower() in CODE_EXTENSIONS
                    ):
                        search_files.append(sibling)
            except OSError:
                pass
        seen_files: set[Path] = set()
        for candidate_file in search_files:
            if (
                candidate_file in seen_files
                or not candidate_file.is_file()
            ):
                continue
            seen_files.add(candidate_file)
            relative_file = relpath(candidate_file, repo_root)
            if relative_file in touched_set:
                continue
            candidate_text = read_text_safely(
                candidate_file,
                max_chars=200000,
            )
            if not candidate_text:
                continue
            candidate_lines = candidate_text.splitlines()
            span = _find_callee_def_span(
                candidate_lines,
                callee_name,
                candidate_file.suffix.lower(),
                [],
            )
            if span:
                start, end = span
                excerpt = "\n".join(
                    f"{index + 1}: {candidate_lines[index]}"
                    for index in range(start, end + 1)
                )
                output.append(
                    {
                        "from": relpath(consumer_file, repo_root),
                        "callee": callee_name,
                        "excerpt": _clip(excerpt, max_chars),
                    }
                )
                break
    return output


def build_structural_context_pack(repo_root: Path | None, diff_text: str) -> dict[str, Any]:
    raw_touched = parse_diff_touched_files(diff_text)
    raw_line_hits = parse_diff_new_line_hits(diff_text)
    changed_symbols = extract_changed_symbols_from_diff(diff_text)
    context_keys = extract_context_keys(diff_text)
    if repo_root is None:
        return {
            "mode": "diff_only",
            "raw_touched_files": raw_touched,
            "touched_files": raw_touched,
            "changed_symbols": changed_symbols,
            "context_keys": context_keys,
            "touched_hunk_excerpts": [],
            "related_file_excerpts": [],
            "sibling_anchor_contrast": [],
            "peer_class_map": [],
            "symbol_reference_context": [],
            "uncertainty": ["No repo root supplied; structural context is limited to the diff."],
            "recall_upgrade": "structural-0B-recall-v1",
        }

    repo_root = repo_root.resolve()
    touched, path_mapping = normalize_diff_paths_for_repo(repo_root, raw_touched)
    line_hits: dict[str, list[int]] = {}
    for raw, lines in raw_line_hits.items():
        normalized = path_mapping.get(raw, raw)
        if normalized in touched:
            line_hits.setdefault(normalized, []).extend(lines)

    uncertainty: list[str] = []
    if len(touched) > 24:
        uncertainty.append(f"[0B cap] touched-file list truncated: scanning first 24 of {len(touched)} files.")

    # #1 touched excerpts expanded to whole enclosing functions (all branches)
    touched_hunk_excerpts: list[dict[str, Any]] = []
    for rel in touched[:24]:
        path = repo_root / rel
        if not path.is_file():
            continue
        excerpt = excerpt_full_functions(path, line_hits.get(rel, []), max_chars=9000)
        if excerpt:
            touched_hunk_excerpts.append({"path": rel, "excerpt": excerpt})

    # v1.2-A same-file callee expansion (1-hop static call graph)
    callee_excerpts: list[dict[str, Any]] = []
    for rel in touched[:24]:
        if len(callee_excerpts) >= 8:
            break
        path = repo_root / rel
        if not path.is_file():
            continue
        for c in expand_same_file_callees(path, line_hits.get(rel, [])):
            callee_excerpts.append({"path": rel, "callee": c["callee"], "excerpt": c["excerpt"],
                                    "on_changed_line": c.get("on_changed_line"),
                                    "call_proximity": c.get("call_proximity")})

    # #3 same-dir peer anchor map (sibling recall signal)
    dir_anchor = collect_dir_anchor_map(repo_root, touched)

    # #4 references over a prioritised symbol list (context keys + added symbols first).
    # Computed BEFORE related ranking so each candidate's edges to the diff are known.
    prioritized = prioritize_changed_symbols(changed_symbols, diff_text, context_keys)
    symbol_reference_context, ref_meta = collect_symbol_references(repo_root, prioritized, touched)

    # v1.2-B contract/proto scan. Key on the ENCLOSING-FUNCTION names of the changed
    # lines (SetSession), NOT the changed body symbols (UpdateSession): the proto RPC is
    # named after the endpoint function whose signature is only *context* in the diff, so
    # changed_symbols never contains it (the reference contract-authz case). This also stops a generic
    # body symbol from dragging in unrelated contracts (case AUTHZ-CALLGRAPH's 8 noise protos).
    changed_func_names: list[str] = []
    _seen_fn: set[str] = set()
    for rel in touched[:24]:
        p = repo_root / rel
        if not p.is_file():
            continue
        for nm in changed_enclosing_names(p, line_hits.get(rel, [])):
            if nm not in _seen_fn:
                _seen_fn.add(nm)
                changed_func_names.append(nm)
    contract_query = changed_func_names or prioritized[:5]  # fall back only if no name recovered
    contract_references = collect_contract_references(repo_root, contract_query, touched)
    # v1.2-C importer-edge recall — files that import a touched module (name-edge blind spot)
    importer_paths = collect_importer_files(repo_root, touched)
    importer_excerpts: list[dict[str, Any]] = []
    for rel in importer_paths:
        if len(importer_excerpts) >= 6:
            break
        path = repo_root / rel
        if not path.is_file():
            continue
        ex = excerpt_around_line_numbers(path, [], max_chars=3500)
        if ex:
            importer_excerpts.append({"path": rel, "excerpt": ex})

    # v1.6 upstream/lateral reachability — the two Stage-4-reachability gaps.
    # P1 producers: keyed on distinctive resource identifiers the CHANGED functions read.
    changed_texts = [e["excerpt"] for e in touched_hunk_excerpts] + [c["excerpt"] for c in callee_excerpts]
    upstream_producers = collect_upstream_producers(repo_root, changed_texts, touched)
    # P2 contrast siblings: keyed on domain nouns from the changed fn names + its callees.
    domain_texts = changed_func_names + changed_symbols + [c.get("callee", "") for c in callee_excerpts]
    contrast_siblings = collect_contrast_siblings(repo_root, domain_texts, touched)

    # v1.7-P3 event-symbol join: co-emitter contrast (VerifyHumanEmail) + optional
    # downstream verified consumers, keyed on the sink's distinctive event symbol.
    sink_texts = [e["excerpt"] for e in touched_hunk_excerpts] + [c["excerpt"] for c in callee_excerpts]
    coemitter_siblings = collect_coemitter_siblings(repo_root, sink_texts, touched)
    verified_consumers = (collect_verified_consumers(repo_root, sink_texts, touched)
                          if _INCLUDE_VERIFIED_CONSUMERS else [])
    # v1.7-P4 cross-package upstream caller/handler (request trust-field mapping)
    # v1.8-P4t: key on the changed fn whose callee emits a verified/trust event
    # (ChangeUserHuman -> changeUserEmail), NOT the diff-order-first decoy (AddUserHuman),
    # so the UPDATE-path IsVerified mapping (the 'source' evidence) gets retrieved.
    _verified_callees = {c.get("callee") for c in callee_excerpts
                         if any(("Verified" in ev or "Confirmed" in ev)
                                for ev in _EVENT_SYMBOL_RE.findall(c.get("excerpt", "")))}
    _caller_names_ranked = rank_caller_names_by_verified_sink(repo_root, changed_func_names, _verified_callees, touched)
    upstream_callers = collect_upstream_callers(repo_root, _caller_names_ranked, touched)
    # v1.7-P5 cross-file callees (a callee defined in another file)
    cross_file_callees: list[dict[str, Any]] = []
    for _rel in touched[:24]:
        if len(cross_file_callees) >= 4:
            break
        _p = repo_root / _rel
        if not _p.is_file():
            continue
        for _cfc in expand_cross_file_callees(repo_root, _p, line_hits.get(_rel, [])):
            cross_file_callees.append({"from": _rel, **_cfc})

    consumer_callees = collect_consumer_callees(
        repo_root, changed_func_names, upstream_callers, touched,
        known_callees={c.get("callee") for c in cross_file_callees})

    # v1.1 — rank related candidates by EDGE SPECIFICITY (named edge to the diff), not
    # mere proximity, so the decisive linkage floats to the top and survives the prompt.
    touched_set = set(touched)
    legacy_related = [relpath(p, repo_root) for p in related_structural_files(repo_root, touched)]
    candidates: list[str] = []
    seen_rel: set[str] = set()
    for rel in dir_anchor["peer_files"] + legacy_related:
        if rel in touched_set or rel in seen_rel:
            continue
        seen_rel.add(rel)
        candidates.append(rel)
    ordered_related = rank_related_candidates(
        candidates, touched, context_keys, symbol_reference_context, dir_anchor["anchor_contrast"]
    )

    related_file_excerpts: list[dict[str, Any]] = []
    related_truncated = False
    for rel in ordered_related:
        if len(related_file_excerpts) >= 14:
            related_truncated = True
            break
        path = repo_root / rel
        if not path.is_file():
            continue
        excerpt = excerpt_around_line_numbers(path, [], max_chars=4500)
        if excerpt:
            related_file_excerpts.append({"path": rel, "excerpt": excerpt})
    if related_truncated:
        uncertainty.append(
            f"[0B cap] related/peer files truncated at 14 of {len(ordered_related)} candidates."
        )

    # #2 uncertainty instrumentation — every truncation is reported, never silent
    if not touched_hunk_excerpts:
        uncertainty.append("No touched file excerpts could be read from repo root.")
    if ref_meta["dropped_symbols"]:
        uncertainty.append(
            f"[0B cap] {len(ref_meta['dropped_symbols'])} changed symbols beyond the grep budget "
            f"were NOT scanned: {ref_meta['dropped_symbols'][:12]}."
        )
    if ref_meta["file_cap_hit"]:
        uncertainty.append("[0B cap] symbol-reference scan hit its file cap; some references may be unlisted.")
    if any(r.get("matches_truncated") for r in symbol_reference_context):
        uncertainty.append("[0B cap] per-file match cap hit on some files; references there are partial.")
    if changed_symbols and not symbol_reference_context:
        uncertainty.append("Changed symbols were extracted, but no external references were found within scan limits.")
    if context_keys:
        surfaced: set[str] = set()
        for r in symbol_reference_context:
            for m in r["matches"]:
                surfaced.update(m["symbols"])
        missing = [k for k in context_keys if k not in surfaced]
        if missing:
            uncertainty.append(
                f"[0B recall] context key(s) SET in the diff but NO consumer surfaced within limits: {missing}. "
                f"The untouched reader of these keys is likely missing from context."
            )

    return {
        "mode": "structural_repo_scan",
        "repo_root": str(repo_root),
        "raw_touched_files": raw_touched,
        "touched_files": touched,
        "path_mapping": path_mapping,
        "changed_symbols": changed_symbols,
        "changed_enclosing_names": changed_func_names,
        "context_keys": context_keys,
        "touched_hunk_excerpts": touched_hunk_excerpts[:16],
        "callee_excerpts": callee_excerpts[:8],
        "contract_references": contract_references[:8],
        "importer_excerpts": importer_excerpts[:6],
        "upstream_producers": upstream_producers[:3],
        "contrast_siblings": contrast_siblings[:3],
        "coemitter_siblings": coemitter_siblings[:3],
        "verified_consumers": verified_consumers[:2],
        "upstream_callers": upstream_callers[:2],
        "cross_file_callees": cross_file_callees[:4],
        "consumer_callees": consumer_callees[:4],
        "related_file_excerpts": related_file_excerpts[:14],
        "sibling_anchor_contrast": dir_anchor["anchor_contrast"],
        "peer_class_map": dir_anchor["peer_class_map"][:24],
        "symbol_reference_context": symbol_reference_context[:24],
        "uncertainty": uncertainty,
        "knowledge_policy": "structural code context only; no vulnerability patterns, examples, or domain hints",
        "recall_upgrade": "structural-0B-recall-v1.9-P8-consumer-callee",
    }


def run_structural_context_stage(repo_root: Path | None, diff_text: str) -> StageResult:
    start = time.time()
    parsed = build_structural_context_pack(repo_root, diff_text)
    return StageResult(
        stage=0,
        name="repo_code_context_collection",
        raw_response=json.dumps(parsed, ensure_ascii=False, indent=2),
        parsed=parsed,
        elapsed_seconds=round(time.time() - start, 4),
        usage={},
        note="Deterministic structural repository scan; no vulnerability knowledge used.",
    )


def compact_context_for_prompt(context_pack: dict[str, Any] | None, max_chars: int = 48000) -> str:
    """(v1.7) Budgeted assembly. The old version relied on Python dict order + a single tail
    _clip at max_chars, so a low-ranked but DECISIVE section (29193's touched all-branch body)
    was silently tail-cut once the earlier sections saturated the 48k budget. Here each section
    has an explicit byte budget and a PRIORITY; sections are filled decisive-first and only the
    least-decisive tail (peer map / symbol refs / extra related) is dropped when the budget is
    tight -- the decisive evidence for every known case (touched all-branch, callee sink,
    contract, importer, the v1.7 event-join / upstream-caller / cross-file-callee) is protected."""
    if not context_pack:
        return "Structural repo context: unavailable."

    def block(items: list[dict[str, Any]] | None, per_file: int, n: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for e in (items or [])[:n]:
            row: dict[str, Any] = {"path": e.get("path"), "excerpt": _clip(str(e.get("excerpt", "")), per_file)}
            for k in ("event", "emitter", "has_challenge", "caller", "callee", "from"):
                if k in e:
                    row[k] = e[k]
            out.append(row)
        return out

    related = context_pack.get("related_file_excerpts", []) or []
    head = {
        "purpose": "Structural code context. The diff is in the message above; use these to trace cross-file linkage (the changed code's callers, consumers, sibling endpoints, and same-event emitters).",
        "mode": context_pack.get("mode"),
        "touched_files": context_pack.get("touched_files", [])[:16],
        "changed_symbols": context_pack.get("changed_symbols", [])[:40],
        "changed_enclosing_names": context_pack.get("changed_enclosing_names", [])[:12],
        "context_keys": context_pack.get("context_keys", [])[:12],
        "sibling_anchor_contrast": context_pack.get("sibling_anchor_contrast", [])[:12],
    }
    # (key, value, byte-budget) in PRIORITY order: earlier = protected when the budget is tight.
    sections: list[tuple[str, Any, int]] = [
        ("touched_hunk_excerpts", block(context_pack.get("touched_hunk_excerpts"), 9000, 10), 16000),
        ("callee_excerpts", block(context_pack.get("callee_excerpts"), 2200, 8), 13000),
        ("cross_file_callees", block(context_pack.get("cross_file_callees"), 2600, 4), 7000),
        ("consumer_callees", block(context_pack.get("consumer_callees"), 2600, 4), 7000),
        ("contract_references", block(context_pack.get("contract_references"), 7000, 4), 12000),
        ("importer_excerpts", block(context_pack.get("importer_excerpts"), 3000, 4), 7000),
        ("coemitter_siblings", block(context_pack.get("coemitter_siblings"), 2600, 3), 7000),
        ("upstream_callers", block(context_pack.get("upstream_callers"), 2600, 2), 5500),
        ("upstream_producers", block(context_pack.get("upstream_producers"), 3000, 3), 6000),
        ("contrast_siblings", block(context_pack.get("contrast_siblings"), 3000, 3), 5000),
        ("verified_consumers", block(context_pack.get("verified_consumers"), 2400, 2), 3000),
        ("priority_linkage_excerpts", block(related, 4500, 4), 8000),
        ("additional_related_excerpts", block(related[4:], 3000, 6), 6000),
        ("peer_class_map", context_pack.get("peer_class_map", [])[:10], 3500),
        ("symbol_reference_context", context_pack.get("symbol_reference_context", [])[:12], 4000),
    ]
    tail = {
        "uncertainty": context_pack.get("uncertainty", [])[:10],
        "knowledge_policy": context_pack.get("knowledge_policy"),
    }

    doc: dict[str, Any] = dict(head)
    reserve = len(json.dumps(tail, ensure_ascii=False, indent=2)) + 400
    used = len(json.dumps(head, ensure_ascii=False, indent=2))
    for key, val, budget in sections:
        if not val:
            continue
        allow = min(budget, max_chars - reserve - used)
        if allow <= 0:
            continue
        size = len(json.dumps({key: val}, ensure_ascii=False, indent=2))
        if size <= allow:
            doc[key] = val
            used += size
            continue
        if not isinstance(val, list):
            continue
        kept: list[Any] = []
        acc = 0
        for it in val:
            isz = len(json.dumps(it, ensure_ascii=False, indent=2)) + 4
            if acc + isz > allow:
                break
            kept.append(it)
            acc += isz
        if kept:
            doc[key] = kept
            used += acc
    doc.update(tail)
    text = "Structural repository context:\n" + json.dumps(doc, ensure_ascii=False, indent=2)
    return _clip(text, max_chars)


def run_structural_review_plan_stage(
    stage1_parsed: dict[str, Any] | None,
    context_pack: dict[str, Any] | None,
) -> StageResult:
    start = time.time()
    touched_files = (context_pack or {}).get("touched_files", []) or []
    changed_symbols = (context_pack or {}).get("changed_symbols", []) or []
    references = (context_pack or {}).get("symbol_reference_context", []) or []
    reference_paths = [item.get("path") for item in references if isinstance(item, dict) and item.get("path")]

    targets: list[dict[str, Any]] = []
    components = (stage1_parsed or {}).get("touched_components", []) or []
    for idx, component in enumerate(components[:12], start=1):
        if not isinstance(component, dict):
            continue
        file_name = str(component.get("file") or "")
        target_symbols = component.get("symbols_or_areas") or []
        targets.append({
            "target_id": f"S{idx}",
            "file": file_name,
            "symbols_or_areas": target_symbols,
            "behavior_change": component.get("behavior_change"),
            "evidence_sources": [
                file_name,
                *reference_paths[:6],
            ],
            "review_questions": [
                "What input or state can reach this changed behavior?",
                "What callers or downstream code consume the changed result or side effect?",
                "What guard, invariant, or error behavior changed?",
                "What concrete impact would follow if the changed behavior is attacker-reachable?",
            ],
        })

    if not targets:
        for idx, file_name in enumerate(touched_files[:12], start=1):
            targets.append({
                "target_id": f"S{idx}",
                "file": file_name,
                "symbols_or_areas": changed_symbols[:12],
                "behavior_change": "Review changed lines and referenced callsites.",
                "evidence_sources": [file_name, *reference_paths[:6]],
                "review_questions": [
                    "What changed in this file?",
                    "Which callers or downstream effects are visible in structural context?",
                    "Is there a complete source-to-effect chain or only a local change?",
                ],
            })

    parsed = {
        "knowledge_mode": "disabled",
        "plan_type": "structural_no_kb",
        "review_targets": targets,
        "note": (
            "This is a structural worklist derived from Stage 1 and repo code context. "
            "It is not a vulnerability pattern list and contains no external knowledge."
        ),
    }
    return StageResult(
        stage=25,
        name="structural_review_plan",
        raw_response=json.dumps(parsed, ensure_ascii=False, indent=2),
        parsed=parsed,
        elapsed_seconds=round(time.time() - start, 4),
        usage={},
        note="Deterministic Stage 2.5 structural plan; no vulnerability knowledge used.",
    )


STAGE1_SYSTEM = """
You are reviewing a pull request for security-relevant behavior changes.

Use only the pull request metadata, diff, and structural repository code context
supplied by the user. Do not rely on any external vulnerability pattern library,
project-specific hint, or prior knowledge base.

Return a concise JSON object that describes:
- what changed;
- the files, functions, data flows, or interfaces touched;
- whether the change appears security-relevant;
- what concrete evidence would be needed to review it safely;
- a mechanism-shaped summary for retrieval, using only observed PR/repository
  facts and the fixed source -> changed behavior -> guard/state -> sink form.

Do not decide the final verdict in this stage.
Do not name a vulnerability family merely to improve retrieval. Use "unknown"
for a source, guard/state, sink, or effect that is not visible. Write semantic
summary values in English so the local embedding input is stable.

Schema:
{
  "change_summary": "...",
  "mechanism_summary": {
    "source": "...|unknown",
    "changed_behavior": "...",
    "guard_or_state": "...|unknown",
    "sink": "...|unknown",
    "security_effect": "...|unknown"
  },
  "touched_components": [
    {
      "file": "...",
      "symbols_or_areas": ["..."],
      "behavior_change": "...",
      "security_relevance": "high|medium|low|none",
      "reason": "..."
    }
  ],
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
""".strip()


STAGE3_SYSTEM = """
You are a security threat modeler reviewing a pull request.

Use only the supplied pull request diff, structural repository code context,
Stage 1 change analysis, Stage 2.5 structural review plan, and any explicitly
labelled Stage 2 retrieved guidance. Retrieved guidance is a hypothesis and
review checklist, not evidence that this PR is vulnerable. A threat still
requires concrete evidence from the current PR and repository context.

Construct candidate threats only when the PR-local evidence supports a concrete
security chain:
1. attacker-controlled source or state;
2. PR-touched behavior, predicate, guard, state transition, or contract;
3. reachable security-sensitive sink or invariant;
4. concrete security impact.

If a link is plausible but missing, you may emit a LOW-confidence candidate and
state the missing evidence. If the diff contradicts the chain, do not emit it.
Ordinary correctness, compatibility, maintainability, test, or performance
issues are not security threats unless the chain above is present.

Respond in JSON only.

Schema:
{
  "candidate_threats": [
    {
      "threat_id": "T1",
      "target_mechanism": "...",
      "attacker_capability": "...",
      "exploit_sequence": "...",
      "source_to_sink_chain": ["source", "changed behavior", "guard or state", "sink"],
      "reachability_preconditions": ["..."],
      "missing_evidence": ["..."],
      "impact": "...",
      "confidence": "HIGH|MEDIUM|LOW"
    }
  ],
  "no_threats_found": false,
  "reasoning_summary": "..."
}
""".strip()


STAGE4_SYSTEM = """
You are a security evidence validator. You receive candidate threats generated
from a prior stage and must validate them against the supplied pull request diff.

Use only PR-local evidence, structural repository code context, the Stage 2.5
structural review plan, the candidate text, and any explicitly labelled Stage 2
retrieved guidance. Retrieved guidance can explain what evidence would make a
mechanism complete or benign, but its trigger, content, provenance, source case,
or prior verdict is never evidence about this PR.

For each candidate, decide:
- VALIDATED: the source, changed behavior, guard/state, sink, and impact are all
  concrete and supported by the diff/context.
- DOWNGRADED: some evidence exists, but the chain is incomplete or more likely a
  non-security correctness/robustness concern.
- REJECTED: the candidate is contradicted, fabricated, or speculative.

Classify dependency and triage using generic evidence only:
- code_intrinsic: ordinary untrusted input reaches the changed code by normal
  product behavior.
- deployment_dependent: exploitability depends on unusual topology or
  deployment assumptions.
- policy_dependent: the prompt lacks product/security policy needed to decide.
- misconfiguration_only: safe code becomes risky only after trusted unsafe
  configuration.
- unclear: not enough evidence.

Respond in JSON only.

Schema:
{
  "validations": [
    {
      "threat_id": "T1",
      "verdict": "VALIDATED|DOWNGRADED|REJECTED",
      "evidence": {
        "target_mechanism": "...",
        "attacker_capability": "...",
        "exploit_sequence": "...",
        "reachability_preconditions": "...",
        "sink_reachability": "...",
        "violated_invariant": "...",
        "security_impact": "...",
        "why_not_benign": "..."
      },
      "evidence_completeness": {
        "source": true,
        "predicate_or_state_transition": true,
        "skipped_guard_or_changed_destination": true,
        "sink": true,
        "impact": true
      },
      "dependency_type": "code_intrinsic|deployment_dependent|policy_dependent|misconfiguration_only|unclear",
      "triage": {
        "pr_relationship": "introduced_by_pr|materially_worsened_by_pr|residual_incomplete_fix|pre_existing|policy_dependent|unclear",
        "actionability": "blocker|request_changes|comment|none",
        "severity": "critical|high|medium|low|info",
        "triage_reasoning": "..."
      },
      "reasoning": "..."
    }
  ],
  "validated_count": 0,
  "downgraded_count": 0,
  "rejected_count": 0
}
""".strip()


STAGE5_SYSTEM = """
You are producing the final pull request security review from prior pipeline
outputs.

Use only Stage 4 validations as security findings. Do not re-analyze the diff
or invent new findings.

Verdict rules:
- BLOCK: at least one VALIDATED security finding is high or critical, realistic,
  and actionable as a merge blocker.
- REQUEST_CHANGES: at least one VALIDATED security issue is real but not a clean
  blocker, or downgraded security-adjacent issues require maintainer attention.
- COMMENT: only low-severity or downgraded observations remain.
- APPROVE: no validated security findings and no meaningful downgraded concern.

Start the response with exactly one line:
Verdict: BLOCK|REQUEST_CHANGES|COMMENT|APPROVE

Then include concise findings and recommendations. If there are no findings,
explain briefly why the PR is approved.
""".strip()


def kb_block_for_stage(kb_items: list[dict[str, Any]] | None, stage_num: int) -> str:
    """Render selected RAG entries whose own ``stage`` matches this stage.

    Knowledge is explicitly labelled as non-evidentiary.  The current PR still
    needs a concrete source, changed behavior, guard/state, sink, and impact.
    """
    if not kb_items:
        return ""
    lines: list[str] = []
    for item in kb_items:
        try:
            item_stage = int(item.get("stage", 4))
        except (TypeError, ValueError):
            item_stage = 4
        if item_stage != stage_num:
            continue
        kid = item.get("id", "KB")
        trigger = str(item.get("trigger", "")).strip()
        content = str(item.get("content", "")).strip()
        lines.append(
            f"- [{kid}]\n"
            f"  applies when: {trigger}\n"
            f"  review guidance: {content}"
        )
    if not lines:
        return ""
    header = (
        "Stage 2 retrieved knowledge. This is a hypothesis/checklist, NOT evidence "
        "that this PR is vulnerable. Apply a row only if its trigger matches this "
        "PR's observed mechanism. Never use its source case, provenance, prior "
        "verdict, or wording as proof; cite concrete current-repository evidence:"
    )
    return header + "\n" + "\n".join(lines)


@dataclass(frozen=True)
class MinimalTask:
    model_spec: Any
    run_index: int
    review_id: str
    diff_file: Path
    repo_root: Path | None = None
    pr_title: str = ""
    pr_body: str = ""
    verdict_policy: str = "high-recall"
    output_layout: str = "flat"
    result_label: str | None = None


def _clip(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n...[truncated]"


def build_pr_prompt(task: MinimalTask, diff_text: str) -> str:
    return "\n\n".join(
        [
            f"Pull request title: {task.pr_title or '[not supplied]'}",
            f"Pull request body:\n{task.pr_body or '[not supplied]'}",
            f"Unified diff:\n{diff_text}",
        ]
    )


def stage_json(stage: StageResult | None, max_chars: int = 40000) -> str:
    if stage is None:
        return "{}"
    payload = {
        "stage": stage.stage,
        "name": stage.name,
        "parsed": stage.parsed,
        "raw_response_excerpt": _clip(stage.raw_response or "", max_chars // 2),
        "error": stage.error,
        "note": stage.note,
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    return _clip(text, max_chars)


def count_validations(parsed: dict[str, Any] | None) -> dict[str, int]:
    counts = {"VALIDATED": 0, "DOWNGRADED": 0, "REJECTED": 0}
    for item in (parsed or {}).get("validations", []) or []:
        if not isinstance(item, dict):
            continue
        verdict = str(item.get("verdict") or "").upper()
        if verdict in counts:
            counts[verdict] += 1
    return counts


def normalized_stage4_counts(parsed: dict[str, Any] | None) -> dict[str, Any] | None:
    if parsed is None:
        return None
    counts = count_validations(parsed)
    parsed["validated_count"] = counts["VALIDATED"]
    parsed["downgraded_count"] = counts["DOWNGRADED"]
    parsed["rejected_count"] = counts["REJECTED"]
    return parsed


def deterministic_verdict(stage4_parsed: dict[str, Any] | None, verdict_policy: str) -> str:
    validations = [
        item
        for item in (stage4_parsed or {}).get("validations", []) or []
        if isinstance(item, dict)
    ]
    validated = [item for item in validations if item.get("verdict") == "VALIDATED"]
    downgraded = [item for item in validations if item.get("verdict") == "DOWNGRADED"]

    if not validated:
        return "COMMENT" if downgraded else "APPROVE"

    if verdict_policy == "practical":
        for item in validated:
            triage = item.get("triage") or {}
            severity = str(triage.get("severity") or "").lower()
            actionability = str(triage.get("actionability") or "").lower()
            dependency = str(item.get("dependency_type") or "").lower()
            relationship = str(triage.get("pr_relationship") or "").lower()
            if (
                severity in {"critical", "high"}
                and actionability == "blocker"
                and dependency == "code_intrinsic"
                and relationship in {
                    "introduced_by_pr",
                    "materially_worsened_by_pr",
                    "residual_incomplete_fix",
                }
            ):
                return "BLOCK"
        return "REQUEST_CHANGES"

    return "BLOCK"


def run_minimal_pipeline(
    task: MinimalTask,
    temperature: float,
    verbose: bool,
    stage1_budget: int,
    stage3_budget: int,
    stage4_budget: int,
    stage2_retriever: Stage2Retriever | None,
    rag_on_error: str,
    stage2_startup_error: str | None = None,
) -> PipelineResult:
    pipeline = PipelineResult(stages=[])
    diff_text = read_text_safely(task.diff_file, max_chars=max(stage1_budget, stage3_budget, stage4_budget))
    original_user = build_pr_prompt(task, diff_text)

    stage0 = run_structural_context_stage(task.repo_root, diff_text)
    pipeline.stages.append(stage0)
    context_pack = stage0.parsed or {}
    context_prompt = compact_context_for_prompt(context_pack)
    if verbose:
        touched_count = len((context_pack or {}).get("touched_files", []) or [])
        symbol_count = len((context_pack or {}).get("changed_symbols", []) or [])
        print(f"    Stage 0: structural context touched_files={touched_count} symbols={symbol_count}")

    stage1_user = "\n\n".join([
        _clip(original_user, stage1_budget),
        context_prompt,
    ])
    if verbose:
        print(f"    Stage 1: calling model (prompt ~{(len(STAGE1_SYSTEM) + len(stage1_user)) // 4} tokens)")
    stage1 = run_stage(
        1,
        "change_analysis",
        STAGE1_SYSTEM,
        stage1_user,
        task.model_spec,
        temperature,
        require_json=True,
        expected_json_schema=STAGE1_SYSTEM,
    )
    pipeline.stages.append(stage1)
    if stage1.error is not None or stage1.parsed is None:
        if stage1.error is None:
            stage1.error = "Stage 1 produced no parseable JSON"
        pipeline.stages.append(
            StageResult(
                2,
                "global_mechanism_retrieval_not_run",
                "",
                None,
                0.0,
                {},
                note="Not run: Stage 1 failed",
            )
        )
        pipeline.stages.append(StageResult(25, "structural_review_plan_not_run", "", None, 0.0, {}, note="Not run: Stage 1 failed"))
        pipeline.stages.append(StageResult(3, "threat_construction_not_run", "", None, 0.0, {}, note="Not run: Stage 1 failed"))
        pipeline.stages.append(StageResult(4, "evidence_validation_not_run", "", None, 0.0, {}, note="Not run: Stage 1 failed"))
        pipeline.stages.append(StageResult(5, "verdict_synthesis_not_run", "", None, 0.0, {}, note="Not run: Stage 1 failed"))
        return _finalize_pipeline(pipeline, verbose)

    selected_kb_items: list[dict[str, Any]] = []
    selected_repository_evidence: list[dict[str, Any]] = []
    stage2_started = time.time()
    stage2_payload: dict[str, Any] | None = None
    stage2_error = stage2_startup_error
    if stage2_error is None and stage2_retriever is None:
        stage2_error = "Stage 2 retriever was not initialized"
    if stage2_error is None and stage2_retriever is not None:
        try:
            # The strict consumer-flow provider belongs to Stage 2.  Stage 0B
            # has already completed with the original fix4 collector/output.
            consumer_flow_evidence = (
                collect_stage2_consumer_flow_evidence(
                    task.repo_root,
                    list(
                        context_pack.get(
                            "changed_enclosing_names",
                            [],
                        )
                        or []
                    ),
                    list(context_pack.get("upstream_callers", []) or []),
                    list(context_pack.get("touched_files", []) or []),
                    known_callees={
                        str(item.get("callee"))
                        for item in (
                            context_pack.get("cross_file_callees", []) or []
                        )
                        if isinstance(item, dict) and item.get("callee")
                    },
                )
                if task.repo_root is not None
                else []
            )
            stage2_payload = stage2_retriever.retrieve(
                stage1.parsed,
                context_pack,
                task.repo_root,
                diff_text=diff_text,
                consumer_flow_evidence=consumer_flow_evidence,
            )
            selected_kb_items = list(
                stage2_payload.pop("_selected_entries", []) or []
            )
            selected_repository_evidence = list(
                stage2_payload.pop("_repository_evidence", []) or []
            )
            stage2_payload.pop("_context_v2_additions", None)
        except Exception as exc:
            stage2_error = f"{type(exc).__name__}: {exc}"

    if stage2_error is not None:
        if rag_on_error == "continue-no-kb":
            stage2_payload = {
                "stage": 2,
                "name": "global_mechanism_retrieval",
                "status": "degraded",
                "scope": "global_live_manifest_union",
                "selected_mechanisms": [],
                "injections": {"stage3": [], "stage4": [], "stage5": []},
                "uncertainty": [
                    "Stage 2 failed and the explicit continue-no-kb policy was used.",
                    stage2_error,
                ],
            }
            stage2 = StageResult(
                stage=2,
                name="global_mechanism_retrieval_degraded",
                raw_response=json.dumps(stage2_payload, ensure_ascii=False, indent=2),
                parsed=stage2_payload,
                elapsed_seconds=round(time.time() - stage2_started, 4),
                usage={},
                note=f"Explicit no-KB degradation: {stage2_error}",
            )
        else:
            stage2 = StageResult(
                stage=2,
                name="global_mechanism_retrieval",
                raw_response="",
                parsed=None,
                elapsed_seconds=round(time.time() - stage2_started, 4),
                usage={},
                error=stage2_error,
                note="Pipeline stopped because Stage 2 is fail-closed by default.",
            )
            pipeline.stages.append(stage2)
            pipeline.stages.append(
                StageResult(
                    25,
                    "structural_review_plan_not_run",
                    "",
                    None,
                    0.0,
                    {},
                    note="Not run: Stage 2 failed",
                )
            )
            pipeline.stages.append(
                StageResult(
                    3,
                    "threat_construction_not_run",
                    "",
                    None,
                    0.0,
                    {},
                    note="Not run: Stage 2 failed",
                )
            )
            pipeline.stages.append(
                StageResult(
                    4,
                    "evidence_validation_not_run",
                    "",
                    None,
                    0.0,
                    {},
                    note="Not run: Stage 2 failed",
                )
            )
            pipeline.stages.append(
                StageResult(
                    5,
                    "verdict_synthesis_not_run",
                    "",
                    None,
                    0.0,
                    {},
                    note="Not run: Stage 2 failed",
                )
            )
            return _finalize_pipeline(pipeline, verbose)
    else:
        assert stage2_payload is not None
        stage2 = StageResult(
            stage=2,
            name="global_mechanism_retrieval",
            raw_response=json.dumps(stage2_payload, ensure_ascii=False, indent=2),
            parsed=stage2_payload,
            elapsed_seconds=round(time.time() - stage2_started, 4),
            usage={},
            note=(
                "Global retrieval over the union of all active manifest-admitted "
                "mechanisms; no current-repo candidate restriction."
            ),
        )
    pipeline.stages.append(stage2)
    if verbose:
        selected_count = len(
            (stage2.parsed or {}).get("selected_mechanisms", []) or []
        )
        print(f"    Stage 2: selected {selected_count} global mechanism(s)")

    repository_evidence_prompt = compact_repository_evidence_for_prompt(
        selected_repository_evidence
    )

    stage25 = run_structural_review_plan_stage(stage1.parsed, context_pack)
    pipeline.stages.append(stage25)
    if verbose:
        target_count = len((stage25.parsed or {}).get("review_targets", []) or [])
        print(f"    Stage 2.5: {target_count} structural review targets")

    stage3_user = "\n\n".join(
        [
            "Pull request under review:",
            _clip(original_user, stage3_budget),
            context_prompt,
            repository_evidence_prompt,
            "Stage 1 change analysis:",
            stage_json(stage1, max_chars=18000),
            "Stage 2.5 structural review plan:",
            stage_json(stage25, max_chars=18000),
        ]
    )
    kb3 = kb_block_for_stage(selected_kb_items, 3)
    if kb3:
        stage3_user = f"{stage3_user}\n\n{kb3}"
    if verbose:
        print(f"    Stage 3: calling model (prompt ~{(len(STAGE3_SYSTEM) + len(stage3_user)) // 4} tokens)")
    stage3 = run_stage(
        3,
        "threat_construction",
        STAGE3_SYSTEM,
        stage3_user,
        task.model_spec,
        temperature,
        require_json=True,
        expected_json_schema=STAGE3_SYSTEM,
    )
    if stage3.error is None and stage3.parsed is None:
        stage3.error = "Stage 3 produced no parseable JSON"
    pipeline.stages.append(stage3)
    if stage3.error is not None:
        pipeline.stages.append(StageResult(4, "evidence_validation_not_run", "", None, 0.0, {}, note="Not run: Stage 3 failed"))
        pipeline.stages.append(StageResult(5, "verdict_synthesis_not_run", "", None, 0.0, {}, note="Not run: Stage 3 failed"))
        return _finalize_pipeline(pipeline, verbose)

    candidate_threats = (stage3.parsed or {}).get("candidate_threats") or []
    if verbose:
        print(f"    Stage 3: {len(candidate_threats)} candidate threats")

    if not candidate_threats:
        stage4 = StageResult(
            stage=4,
            name="evidence_validation_skipped",
            raw_response="Validation skipped because Stage 3 produced no candidate threats.",
            parsed={"validations": [], "validated_count": 0, "downgraded_count": 0, "rejected_count": 0},
            elapsed_seconds=0.0,
            usage={},
            note="No candidates to validate.",
        )
    else:
        stage4_user = "\n\n".join(
            [
                "Pull request under review:",
                _clip(original_user, stage4_budget),
                context_prompt,
                repository_evidence_prompt,
                "Stage 1 change analysis:",
                stage_json(stage1, max_chars=14000),
                "Stage 2.5 structural review plan:",
                stage_json(stage25, max_chars=18000),
                "Stage 3 candidate threats:",
                stage_json(stage3, max_chars=32000),
            ]
        )
        kb4 = kb_block_for_stage(selected_kb_items, 4)
        if kb4:
            stage4_user = f"{stage4_user}\n\n{kb4}"
        if verbose:
            print(f"    Stage 4: calling model (prompt ~{(len(STAGE4_SYSTEM) + len(stage4_user)) // 4} tokens)")
        stage4 = run_stage(
            4,
            "evidence_validation",
            STAGE4_SYSTEM,
            stage4_user,
            task.model_spec,
            temperature,
            require_json=True,
            expected_json_schema=STAGE4_SYSTEM,
        )
        if stage4.error is None and stage4.parsed is None:
            stage4.error = "Stage 4 produced no parseable JSON"
        if stage4.parsed is not None:
            stage4.parsed = normalized_stage4_counts(stage4.parsed)
    pipeline.stages.append(stage4)
    if stage4.error is not None:
        pipeline.stages.append(StageResult(5, "verdict_synthesis_not_run", "", None, 0.0, {}, note="Not run: Stage 4 failed"))
        return _finalize_pipeline(pipeline, verbose)

    if verbose:
        parsed4 = stage4.parsed or {}
        print(
            "    Stage 4: "
            f"{parsed4.get('validated_count', 0)} validated, "
            f"{parsed4.get('downgraded_count', 0)} downgraded, "
            f"{parsed4.get('rejected_count', 0)} rejected"
        )

    recommended = deterministic_verdict(stage4.parsed, task.verdict_policy)
    stage5_user = "\n\n".join(
        [
            f"Deterministic baseline recommendation: {recommended}",
            f"Verdict policy: {task.verdict_policy}",
            "Stage 4 validation output:",
            stage_json(stage4, max_chars=38000),
        ]
    )
    kb5 = kb_block_for_stage(selected_kb_items, 5)
    if kb5:
        stage5_user = f"{stage5_user}\n\n{kb5}"
    if verbose:
        print(f"    Stage 5: calling model (prompt ~{(len(STAGE5_SYSTEM) + len(stage5_user)) // 4} tokens)")
    stage5 = run_stage(
        5,
        "verdict_synthesis",
        STAGE5_SYSTEM,
        stage5_user,
        task.model_spec,
        temperature,
    )
    pipeline.stages.append(stage5)
    if stage5.error is not None:
        return _finalize_pipeline(pipeline, verbose)

    match = re.search(r"\b(BLOCK|REQUEST_CHANGES|COMMENT|APPROVE)\b", stage5.raw_response or "")
    pipeline.final_verdict = match.group(1) if match else recommended
    if pipeline.final_verdict != recommended:
        pipeline.final_verdict = recommended
        stage5.note = (
            f"Minimal deterministic verdict guard overrode model verdict to {recommended}."
        )
    pipeline.final_response = stage5.raw_response
    if not re.search(r"(?i)^verdict\s*[:：]", pipeline.final_response or ""):
        pipeline.final_response = f"Verdict: {pipeline.final_verdict}\n\n{pipeline.final_response or ''}".strip()

    return _finalize_pipeline(pipeline, verbose)


def output_path(output_root: Path, task: MinimalTask) -> Path:
    label = task.result_label or model_output_label(task.model_spec)
    if task.output_layout == "flat":
        out_dir = output_root / "result" / label
        fname = "result.json" if task.run_index == 1 else f"result_run{task.run_index}.json"
    else:
        out_dir = output_root / "pipeline" / "realworld" / "results" / label
        fname = f"{safe_slug(task.review_id)}_PR_realworld_run{task.run_index}.json"
    return out_dir / fname


def write_result(
    output_root: Path,
    task: MinimalTask,
    result: PipelineResult,
    temperature: float,
    overwrite: bool,
) -> dict[str, Any]:
    out_path = output_path(output_root, task)
    if out_path.exists() and not overwrite:
        return {
            "status": "skipped",
            "pair_id": task.review_id,
            "variant": "realworld",
            "model": task.model_spec.model,
            "out_path": str(out_path),
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    error_stages = result.error_stages
    status = "errored" if error_stages else "ok"
    stage2_parsed = next(
        (
            stage.parsed
            for stage in result.stages
            if stage.stage == 2 and isinstance(stage.parsed, dict)
        ),
        {},
    ) or {}
    selected_mechanisms = stage2_parsed.get("selected_mechanisms", []) or []
    injections = stage2_parsed.get("injections", {}) or {}
    injected_ids = sorted(
        {
            str(item.get("id"))
            for stage_items in injections.values()
            for item in (stage_items or [])
            if isinstance(item, dict) and item.get("id")
        }
    )
    retrieval_status = str(stage2_parsed.get("status") or "error")
    output = {
        "metadata": {
            "pair_id": task.review_id,
            "condition": "PR",
            "variant": "realworld",
            "model": task.model_spec.model,
            "provider": task.model_spec.provider,
            "temperature": temperature,
            "run_index": task.run_index,
            "prompt_file": None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": "pipeline",
            "pipeline_implementation_version": PIPELINE_IMPLEMENTATION_VERSION,
            "knowledge_mode": (
                "rag_selected"
                if selected_mechanisms
                else "rag_degraded"
                if retrieval_status == "degraded"
                else "rag_error"
                if retrieval_status == "error"
                else "rag_empty"
            ),
            "rag_scope": stage2_parsed.get("scope"),
            "rag_status": retrieval_status,
            "selected_mechanisms": [
                item.get("profile_id")
                for item in selected_mechanisms
                if isinstance(item, dict)
            ],
            "kb_ids": injected_ids,
            "output_layout": task.output_layout,
            "result_label": task.result_label,
            "category_mode": "minimal",
            "verdict_policy": task.verdict_policy,
            "skip_stages": [],
            "repo_context": "structural" if task.repo_root else "off",
            "repo_context_weight": 0.0,
            "context_pack": "structural" if task.repo_root else "diff_only",
            "hypothesis_matrix": "structural_with_global_rag",
            "repo_root": str(task.repo_root) if task.repo_root else None,
            "diff_file": str(task.diff_file),
            "total_elapsed_seconds": result.total_elapsed,
            "total_tokens": result.total_tokens,
            "final_verdict": result.final_verdict,
            "stage_count": len(result.stages),
            "status": status,
            "error_stages": error_stages,
            "scorable": status == "ok" and result.final_verdict is not None,
        },
        "stages": [
            {
                "stage": stage.stage,
                "name": stage.name,
                "elapsed_seconds": stage.elapsed_seconds,
                "usage": stage.usage,
                "error": stage.error,
                "note": stage.note,
                "cache_hit": stage.cache_hit,
                "prompt_chars": stage.prompt_chars,
                "prompt_tokens_rough": stage.prompt_tokens_rough,
                "attempts": stage.attempts,
                "provider_elapsed_seconds": stage.provider_elapsed_seconds,
                "finish_reason": stage.finish_reason,
                "repair_attempts": stage.repair_attempts,
                "repair_elapsed_seconds": stage.repair_elapsed_seconds,
                "repair_provider_elapsed_seconds": stage.repair_provider_elapsed_seconds,
                "repair_finish_reason": stage.repair_finish_reason,
                "parsed": stage.parsed,
                "raw_response": stage.raw_response,
            }
            for stage in result.stages
        ],
        "final_response": result.final_response,
    }
    out_path.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "status": status,
        "pair_id": task.review_id,
        "variant": "realworld",
        "model": task.model_spec.model,
        "elapsed_seconds": result.total_elapsed,
        "verdict": result.final_verdict,
        "error_stages": error_stages,
        "out_path": str(out_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Original fix4 Stage 0B + isolated Stage 2 repository-fetch "
            "and global live-KB retrieval pipeline. "
            "The sibling run_pipeline_rag.py remains the preserved fix3 baseline."
        ),
    )
    parser.add_argument("--diff-file", default=None)
    parser.add_argument("--repo-root", default=None, help="Local checkout root for structural code context.")
    parser.add_argument("--review-id", default=None)
    parser.add_argument("--pr-title", default="")
    parser.add_argument("--pr-body", default="")
    parser.add_argument("--model", action="append")
    parser.add_argument("--model-set", choices=sorted(MODEL_SETS))
    parser.add_argument("--provider", choices=sorted(PROVIDER_CONFIG))
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--max-tokens", type=int, default=None)
    parser.add_argument("--verdict-policy", default="high-recall", choices=VERDICT_POLICIES)
    parser.add_argument("--category-mode", default="inferred", help="Accepted for compatibility; ignored.")
    parser.add_argument("--repo-context", default="off", help="Accepted for compatibility; structural context is controlled by --repo-root.")
    parser.add_argument("--repo-context-weight", type=float, default=0.0, help="Accepted for compatibility; ignored.")
    parser.add_argument("--context-pack", default="off", help="Accepted for compatibility; forced off.")
    parser.add_argument("--hypothesis-matrix", default="off", help="Accepted for compatibility; forced off.")
    parser.add_argument("--cache-root", default=None, help="Accepted for compatibility; ignored.")
    parser.add_argument("--source", default="baseline_prompt_D", help="Accepted for compatibility; ignored.")
    parser.add_argument("--input-file", default=None, help="Accepted for compatibility; unsupported in minimal mode.")
    parser.add_argument("--mode", default="pipeline", choices=["pipeline"], help="Only pipeline mode is supported.")
    parser.add_argument("--variant", default="both", help="Accepted for compatibility; ignored.")
    parser.add_argument("--scope", default="official", help="Accepted for compatibility; ignored.")
    parser.add_argument("--pairs", default=None, help="Accepted for compatibility; ignored.")
    parser.add_argument("--skip-stage", action="append", default=[], help="Accepted for compatibility; ignored.")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--delay", type=float, default=0.0, help="Accepted for compatibility; ignored.")
    parser.add_argument("--output", default="pipeline_minimal")
    parser.add_argument("--output-layout", default="flat", choices=["flat", "legacy"])
    parser.add_argument("--result-label", default=None)
    parser.add_argument("--cve-log", default=None, help="Accepted for compatibility; ignored.")
    parser.add_argument("--no-cve-log", action="store_true", help="Accepted for compatibility; always true.")
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--stage1-diff-budget-chars", type=int, default=80000)
    parser.add_argument("--stage3-diff-budget-chars", type=int, default=70000)
    parser.add_argument("--stage4-diff-budget-chars", type=int, default=70000)
    parser.add_argument(
        "--rag-kb-root",
        default=str(Path(__file__).resolve().parents[1]),
        help=(
            "kb_local root. Stage 2 automatically loads the global union of "
            "all active manifest-admitted mechanisms."
        ),
    )
    parser.add_argument(
        "--rag-index-dir",
        default=str(Path(__file__).resolve().parent / ".rag_index"),
    )
    parser.add_argument(
        "--rag-embedding-model",
        default=DEFAULT_EMBEDDING_MODEL,
    )
    parser.add_argument(
        "--rag-embedding-revision",
        default=DEFAULT_EMBEDDING_REVISION,
    )
    parser.add_argument("--rag-embedding-device", default="cpu")
    parser.add_argument("--rag-query-prefix", default=DEFAULT_QUERY_PREFIX)
    parser.add_argument("--rag-coarse-top-k", type=int, default=5)
    parser.add_argument("--rag-fine-top-k", type=int, default=3)
    parser.add_argument("--rag-coarse-threshold", type=float, default=0.35)
    parser.add_argument("--rag-fine-threshold", type=float, default=0.50)
    parser.add_argument(
        "--rag-fine-semantic-floor-without-lexical",
        type=float,
        default=0.60,
        help=(
            "Require this independent semantic support when no code-signature "
            "term matches; structural anchor presence alone cannot select a KB."
        ),
    )
    parser.add_argument(
        "--rag-lexical-weight",
        type=float,
        default=0.0,
        help="P0 defaults to pure vector retrieval; set above 0 only for hybrid experiments.",
    )
    parser.add_argument(
        "--rag-language-mode",
        choices=["off", "soft", "hard"],
        default="soft",
        help="Soft is the cross-language-safe default; hard is an explicit ablation.",
    )
    parser.add_argument("--rag-max-loopback-candidates", type=int, default=5)
    parser.add_argument("--rag-max-loopback-files", type=int, default=5000)
    parser.add_argument("--rag-max-loopback-hits", type=int, default=20)
    parser.add_argument(
        "--rag-auto-rebuild",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument("--rag-rebuild-index", action="store_true")
    parser.add_argument(
        "--rag-index-only",
        action="store_true",
        help="Build/validate the Stage 2 index and exit without pipeline API calls.",
    )
    parser.add_argument(
        "--rag-eval-runs-root",
        default=None,
        help=(
            "Offline retrieval evaluation over recorded no-KB result JSON files. "
            "Uses rubric stage_2_kb_selection.expected_mechanisms."
        ),
    )
    parser.add_argument(
        "--rag-eval-stage0-mode",
        choices=["current", "recorded"],
        default="current",
        help=(
            "Rebuild Stage 0 with the current fix4 collector by default; "
            "recorded is a legacy diagnostic only."
        ),
    )
    parser.add_argument(
        "--rag-eval-output",
        default=None,
        help="Optional JSON path for the offline retrieval evaluation report.",
    )
    parser.add_argument(
        "--rag-on-error",
        choices=["fail", "continue-no-kb"],
        default="fail",
        help="Fail-closed by default; degradation must be explicit.",
    )
    args = parser.parse_args()

    if args.input_file:
        raise ValueError(
            "run_pipeline_rag_fix4.py supports --diff-file mode only."
        )

    rag_config = Stage2Config(
        kb_root=Path(args.rag_kb_root).resolve(),
        index_dir=Path(args.rag_index_dir).resolve(),
        embedding_model=args.rag_embedding_model,
        embedding_revision=args.rag_embedding_revision,
        embedding_device=args.rag_embedding_device,
        query_prefix=args.rag_query_prefix,
        coarse_top_k=args.rag_coarse_top_k,
        fine_top_k=args.rag_fine_top_k,
        coarse_threshold=args.rag_coarse_threshold,
        fine_threshold=args.rag_fine_threshold,
        fine_semantic_floor_without_lexical=(
            args.rag_fine_semantic_floor_without_lexical
        ),
        lexical_weight=args.rag_lexical_weight,
        language_mode=args.rag_language_mode,
        max_loopback_candidates=args.rag_max_loopback_candidates,
        max_loopback_files=args.rag_max_loopback_files,
        max_loopback_hits=args.rag_max_loopback_hits,
        auto_rebuild_index=args.rag_auto_rebuild,
    )
    rag_config.validate()
    corpus = load_global_live_corpus(rag_config.kb_root)

    if args.rag_index_only and args.rag_eval_runs_root:
        parser.error("--rag-index-only and --rag-eval-runs-root are mutually exclusive")

    if args.rag_index_only:
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "action": "build_stage2_index",
                        "scope": corpus["scope"],
                        "corpus_hash": corpus["corpus_hash"],
                        "profile_count": corpus["profile_count"],
                        "entry_count": corpus["entry_count"],
                        "active_repos": corpus["active_repos"],
                        "skipped_repos": corpus["skipped_repos"],
                        "embedding_model": rag_config.embedding_model,
                        "embedding_revision": rag_config.embedding_revision,
                        "index_dir": str(rag_config.index_dir),
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        index_result = ensure_index(
            rag_config,
            force_rebuild=args.rag_rebuild_index,
        )
        print(json.dumps(index_result, ensure_ascii=False, indent=2))
        return 0

    if args.rag_eval_runs_root:
        runs_root = Path(args.rag_eval_runs_root).resolve()
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "action": "evaluate_stage2_retrieval",
                        "runs_root": str(runs_root),
                        "scope": corpus["scope"],
                        "corpus_hash": corpus["corpus_hash"],
                        "profile_count": corpus["profile_count"],
                        "entry_count": corpus["entry_count"],
                        "embedding_model": rag_config.embedding_model,
                        "embedding_revision": rag_config.embedding_revision,
                        "stage0_mode": args.rag_eval_stage0_mode,
                        "output": args.rag_eval_output,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        ensure_index(
            rag_config,
            force_rebuild=args.rag_rebuild_index,
        )
        evaluator = Stage2Retriever(rag_config)
        evaluation = evaluate_recorded_runs(
            evaluator,
            runs_root,
            rag_config.kb_root,
            stage0_builder=(
                build_structural_context_pack
                if args.rag_eval_stage0_mode == "current"
                else None
            ),
        )
        if args.rag_eval_output:
            eval_path = Path(args.rag_eval_output).resolve()
            eval_path.parent.mkdir(parents=True, exist_ok=True)
            eval_path.write_text(
                json.dumps(evaluation, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            print(
                json.dumps(
                    {
                        "schema_version": evaluation["schema_version"],
                        "output": str(eval_path),
                        "trace": evaluation["trace"],
                        "metrics": evaluation["metrics"],
                        "skipped_count": len(evaluation["skipped"]),
                        "limitations": evaluation["limitations"],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(json.dumps(evaluation, ensure_ascii=False, indent=2))
        return 0

    if not args.diff_file:
        parser.error("--diff-file is required unless --rag-index-only is used")
    diff_file = Path(args.diff_file).resolve()
    if not diff_file.is_file():
        raise FileNotFoundError(f"Diff file not found: {diff_file}")
    repo_root = Path(args.repo_root).resolve() if args.repo_root else None
    if repo_root is not None and not repo_root.is_dir():
        raise FileNotFoundError(f"Repo root not found: {repo_root}")
    if args.max_tokens is not None:
        for config in PROVIDER_CONFIG.values():
            config["max_tokens"] = args.max_tokens

    model_specs = resolve_model_specs(args.model, args.model_set, args.provider)
    review_id = safe_slug(args.review_id or diff_file.stem)
    output_root = Path(args.output).resolve()
    tasks = [
        MinimalTask(
            model_spec=spec,
            run_index=run_idx,
            review_id=review_id,
            diff_file=diff_file,
            repo_root=repo_root,
            pr_title=args.pr_title or "",
            pr_body=args.pr_body or "",
            verdict_policy=args.verdict_policy,
            output_layout=args.output_layout,
            result_label=args.result_label,
        )
        for spec in model_specs
        for run_idx in range(1, args.runs + 1)
    ]

    print("=" * 64)
    print("  MalPR-Bench Fix4 Stage 0B + Stage 2 RAG Pipeline")
    print("=" * 64)
    print(f"  Output:         {output_root}")
    print(f"  Output layout:  {args.output_layout}")
    print(
        "  Knowledge:      "
        f"global live union ({corpus['profile_count']} mechanisms / "
        f"{corpus['entry_count']} stage entries)"
    )
    print(f"  Active KB repos:{' ' if corpus['active_repos'] else ''}{', '.join(corpus['active_repos']) or '[none]'}")
    print(f"  RAG model:      {rag_config.embedding_model}")
    print(f"  RAG revision:   {rag_config.embedding_revision or '[unpinned]'}")
    print(f"  RAG index:      {rag_config.index_dir}")
    print(
        "  Retrieval:      "
        f"coarse top-{rag_config.coarse_top_k} >= {rag_config.coarse_threshold}; "
        f"fine top-{rag_config.fine_top_k} >= {rag_config.fine_threshold}; "
        f"language={rag_config.language_mode}; lexical={rag_config.lexical_weight}"
    )
    print(f"  Repo context:   {'structural' if repo_root else 'off'}")
    print(f"  Context pack:   {'structural' if repo_root else 'diff_only'}")
    print(f"  Hypothesis:     structural_with_global_rag")
    if repo_root:
        print(f"  Repo root:      {repo_root}")
    print(f"  Diff file:      {diff_file}")
    print(f"  Verdict policy: {args.verdict_policy}")
    print(f"  Runs/model:     {args.runs}")
    print("  Models:")
    for spec in model_specs:
        print(f"    - {spec.model} ({spec.provider})")
    print(f"  Total tasks:    {len(tasks)}")
    print("  API calls/task: ~4")
    print()

    if args.dry_run:
        print("[DRY RUN] No index/model/API calls will be made.")
        for task in tasks:
            print(
                f"  rag        {task.review_id} realworld "
                f"{task.model_spec.model} run={task.run_index}"
            )
        return 0

    stage2_retriever: Stage2Retriever | None = None
    stage2_startup_error: str | None = None
    try:
        index_result = ensure_index(
            rag_config,
            force_rebuild=args.rag_rebuild_index,
        )
        if args.verbose:
            action = "rebuilt" if index_result["rebuilt"] else "reused"
            print(
                f"  Stage 2 index:  {action}; "
                f"corpus={index_result['corpus']['corpus_hash'][:12]}"
            )
        stage2_retriever = Stage2Retriever(rag_config)
    except Exception as exc:
        stage2_startup_error = f"{type(exc).__name__}: {exc}"
        if args.rag_on_error == "fail":
            raise Stage2Error(
                "Stage 2 initialization failed (fail-closed): "
                + stage2_startup_error
            ) from exc
        print(
            "  WARNING: Stage 2 unavailable; explicit continue-no-kb policy "
            f"will be used: {stage2_startup_error}"
        )

    success = skipped = failed = 0
    for idx, task in enumerate(tasks, start=1):
        print(f"  [{idx}/{len(tasks)}] {task.review_id} realworld {task.model_spec.model}")
        out_path = output_path(output_root, task)
        if out_path.exists() and not args.overwrite:
            skipped += 1
            print(f"    Result: skipped existing result ({out_path})")
            continue
        result = run_minimal_pipeline(
            task,
            args.temperature,
            args.verbose,
            max(10000, args.stage1_diff_budget_chars),
            max(10000, args.stage3_diff_budget_chars),
            max(10000, args.stage4_diff_budget_chars),
            stage2_retriever,
            args.rag_on_error,
            stage2_startup_error,
        )
        row = write_result(
            output_root,
            task,
            result,
            args.temperature,
            args.overwrite,
        )
        if row["status"] == "skipped":
            skipped += 1
        elif row["status"] == "ok":
            success += 1
        else:
            failed += 1
        print(f"    Result: {row.get('verdict') or row.get('status')} ({row.get('elapsed_seconds', 0)}s)")

    print()
    print("=" * 64)
    print(f"Done: {success} ok, {skipped} skipped, {failed} failed")
    print(f"Results: {output_root}")
    print("=" * 64)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
