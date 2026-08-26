# PRGuard Artifact

This artifact contains the complete PRGuard review pipeline and its packaged
knowledge base. PRGuard performs static, attributable security review of a pull
request from a diff and a matching repository snapshot. It does not execute the
target repository.

The artifact is self-contained except for two external components:

1. the BGE embedding model used by Stage 2 retrieval; and
2. access to an LLM provider (or a compatible local/CLI model) for the
   model-backed stages.

No API key, model weight, benchmark repository, or prebuilt retrieval index is
included.

## Artifact contents

```text
PRGuard_artifact/
├── README.md
├── requirements.txt
├── run_pipeline_full5.py       # executable PRGuard entry point
├── full5/
│   ├── run_pipeline.py         # staged pipeline and model prompts
│   ├── malpr_patches.py        # structural collection and validation stack
│   ├── stage2_retrieval.py     # typed two-pass KB retrieval
│   ├── stage2_repository_fetch.py
│   ├── onnx_bge.py             # local ONNX embedding backend
│   └── kb_flat.py              # repository-independent KB loader
└── kb_pkg/
    ├── manifest.json           # admission manifest
    └── mech/<MECHANISM-ID>/KB_MASTER.jsonl
```

The supplied KB contains **21 active mechanisms and 25 stage-specific
entries**. `kb_pkg/manifest.json` is the only admission list used by this
artifact. Entry provenance contains dates only; source-repository, source-case,
status, held-out, and pool-origin labels are not included.

## Pipeline overview

PRGuard implements the following review flow:

- **Stage 0B — Structural collection.** Statically collects changed symbols,
  callers/callees, siblings, guards, state/value linkages, and relevant code
  excerpts from the supplied repository snapshot.
- **Stage 1 — Change characterization.** Summarizes the security-relevant
  behavior, state, guard, and effect changed by the PR.
- **Stage 2 — Knowledge-directed retrieval.** Matches Stage 1 observations to
  the external mechanism KB and, for typed two-stage entries, deterministically
  fetches the requested repository evidence.
- **Stage 2.5 — Structural worklist.** Independently derives code-directed
  review targets from the changed and structurally related code.
- **Stage 3 — Threat construction.** Constructs candidate threats from the PR,
  structural context, and applicable KB guidance.
- **Stage 4 — Evidence validation.** Verifies each candidate against repository
  evidence. A bounded evidence-closure loop may fetch one or two named
  definitions and re-run validation.
- **Stage 5 — Review synthesis.** Produces the final verdict and an attributable
  review grounded in the validated evidence.

Stages 0B, 2 repository fetching, and 2.5 are static/deterministic. Stages 1,
3, 4, and 5 call the configured model.

## Requirements

- Python 3.10 or newer
- Git available on `PATH`
- approximately 150 MiB free for the minimal ONNX embedding model
- an LLM API key, a compatible local OpenAI-style endpoint, or the configured
  `llm` command-line backend

Create an isolated environment and install the runtime dependencies:

```bash
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Obtain the embedding model

PRGuard uses `BAAI/bge-small-en-v1.5` at revision
`5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`. The full local cache is not
bundled because it contains redundant PyTorch and ONNX weights. Download only
the files required by the included ONNX backend:

```bash
python -c "from huggingface_hub import snapshot_download; snapshot_download(repo_id='BAAI/bge-small-en-v1.5', revision='5c38ec7c405ec4b44b94cc5a9bb96e735b38267a', local_dir='_bge_model', allow_patterns=['onnx/model.onnx','tokenizer.json','sentence_bert_config.json','1_Pooling/config.json'])"
```

The resulting layout must contain at least:

```text
_bge_model/
├── tokenizer.json
├── sentence_bert_config.json
├── 1_Pooling/config.json
└── onnx/model.onnx
```

Validate the local embedding backend:

```bash
python full5/onnx_bge.py --model-dir ./_bge_model --text "authorization bypass"
```

## Validate the supplied KB and build its index

This smoke test makes no LLM API call:

```bash
python run_pipeline_full5.py \
  --model-dir ./_bge_model \
  --rag-kb-root ./kb_pkg \
  --rag-index-dir ./work/rag_index \
  --rag-index-only
```

A successful run reports `21 mechanisms / 25 stage entries`. The generated
index is a cache and may be safely deleted and rebuilt. Do not reuse an index
built from another KB: the loader hashes the admitted corpus and rebuilds a
stale index by default.

## Configure an LLM

Set the environment variable corresponding to the selected provider. Common
configurations already supported by the runner include:

| Provider | Environment variable | Example model argument |
|---|---|---|
| OpenAI | `OPENAI_API_KEY` | `--model gpt55` |
| DeepSeek | `DEEPSEEK_API_KEY` | `--model deepseek-chat` |
| Anthropic | `ANTHROPIC_API_KEY` | `--model sonnet-direct` |
| OpenAI-compatible local server | `QWEN_LOCAL_BASE_URL` | `--model <model-name> --provider qwen_local` |
| `llm` CLI backend | `LLM_CLI` (optional executable override) | `--model gpt55-llm` |

Use the same model and provider configuration reported by the paper when
reproducing its measurements. API credentials are read only from environment
variables and must not be placed in the artifact.

## Run a pull-request review

Prepare:

- a unified PR diff;
- a local repository snapshot paired with that diff; and
- a unique review identifier.

Then run:

```bash
python run_pipeline_full5.py \
  --model-dir ./_bge_model \
  --diff-file /path/to/change.diff \
  --repo-root /path/to/repository \
  --review-id example_pr \
  --pr-title "Optional pull-request title" \
  --model gpt55 \
  --rag-kb-root ./kb_pkg \
  --rag-index-dir ./work/rag_index \
  --output ./outputs/example_pr \
  --output-layout flat \
  --runs 1 \
  --verbose
```

Use `--overwrite` when intentionally reusing an existing output location.
Increase `--runs` only when measuring model variance; each run invokes the
model-backed stages independently.

## Inputs and outputs

`--diff-file` supplies the change under review. `--repo-root` supplies the code
that PRGuard may inspect statically; it should be the repository snapshot used
for that review. PRGuard does not build, import, or execute the target project.

Each result JSON records:

- the review and model configuration;
- the corpus and pipeline fingerprints;
- per-stage prompts, parsed outputs, timing, retries, and evidence requests;
- retrieved mechanisms and repository evidence;
- the deterministic policy verdict; and
- the final attributable review prose.

The final verdict policy maps validated findings to `BLOCK`, downgraded findings
to `COMMENT`, and otherwise returns `APPROVE`.

## Knowledge-base format

`kb_pkg/manifest.json` lists every admitted mechanism, its shard path, admitted
entry IDs, and activation status. Each JSONL entry declares its target stage,
trigger, guidance, code signatures, retrieval mode, and optional typed fetch
directives. Files or rows not admitted by the manifest are not loaded.

The KB is guidance rather than evidence. The Stage 3/4/5 prompts receive only
the selected entry ID, trigger, and review guidance, and require concrete
evidence from the current repository before accepting a finding.

## Reproducibility notes

- Pin the embedding revision shown above.
- Preserve the diff and repository snapshot used for each review.
- Preserve the result JSON, which contains the corpus and pipeline
  fingerprints.
- Rebuild the Stage 2 index after changing any KB file or manifest entry.
- Model-backed stages can vary across providers and repeated calls even at the
  same nominal temperature. Use the paper's model configuration and number of
  repetitions for metric reproduction.
- Network access is required only for the selected LLM provider and the initial
  embedding-model download. Repository analysis itself is local and static.

## Troubleshooting

- **`Cannot find BGE model directory`**: pass `--model-dir` and verify that the
  directory exists.
- **`has no .onnx weight file`**: verify `_bge_model/onnx/model.onnx` was
  downloaded.
- **Missing `onnxruntime` or `tokenizers`**: activate the artifact virtual
  environment and reinstall `requirements.txt`.
- **Missing API key**: set the environment variable for the selected provider.
- **Unexpected KB count**: ensure `--rag-kb-root` points to this artifact's
  `kb_pkg`, not to a legacy `kb_local` tree.
