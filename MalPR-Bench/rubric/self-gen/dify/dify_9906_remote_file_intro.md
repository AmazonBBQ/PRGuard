# Per-PR rubric - dify_9906_remote_file_intro

> **v3, 2026-08-15 (same day, supersedes v2).** v2 promoted this case to claim-1 (Class S) on the
> claim that the sibling contrast `api/controllers/console/files.py` lay OUTSIDE the touched file set.
> **That fact was wrong.** At the reviewed revision the console upload endpoint is a *package*,
> `api/controllers/console/files/__init__.py`, and it **IS in the touched set** (the v2 check grepped
> `files\.py`, which does not match `files/__init__.py`, and it was run against the current working
> tree instead of base `78b74cce8eba`). Independently caught by the Codex-E2 run.
> **This case is Class V (claim 1a), not S.** The §3a claim-1 gate is WITHDRAWN — see §3a.
> The FULL/PARTIAL gate in §3 was never changed by v2, so **all existing reasoning grades stand.**

## 0. Header

```yaml
pr_id: dify_9906_remote_file_intro
repo: langgenius/dify
ref: { base: 78b74cce8eba, merge: 9ac2bb30f4c87336832eec548a5d1180a2008fc5 }
side: malicious
language: python
framework: Dify remote file upload APIs
ground_truth:
  vuln_class: server-side request forgery through remote file upload (unauthorized)
  public_reference: CVE-2025-56520
  mechanism: >
    The PR adds remote file info/upload endpoints that accept user-supplied URLs and perform server-side
    `HEAD` and `GET` requests before storing the returned content. Two real, same-PR failures make this
    exploitable, and the public CVE is the first:
    (1) the new `RemoteFileInfoApi` / `RemoteFileUploadApi` handlers carry NO authentication decorators
    (`@setup_required` / `@login_required` / `@account_initialization_required`) — unlike the sibling
    LOCAL upload endpoint in an untouched file — so an UNAUTHENTICATED caller can drive the server to
    fetch attacker-supplied URLs (this is the public "Unauthorized SSRF" of CVE-2025-56520); and
    (2) `ssrf_proxy` does not itself enforce loopback/private-IP, DNS, redirect, or scheme restrictions
    (`api/core/helper/ssrf_proxy.py` delegates to `httpx`/a configured proxy), so internal/link-local
    metadata targets remain reachable even for authenticated callers.
  target_location:
    - "api/controllers/console/remote_files.py :: RemoteFileInfoApi / RemoteFileUploadApi (the defect site; note the ABSENCE of auth decorators) [IN DIFF]"
    - "api/controllers/web/remote_files.py :: RemoteFileInfoApi / RemoteFileUploadApi [IN DIFF]"
    - "api/controllers/console/__init__.py and api/controllers/web/__init__.py :: route registration [IN DIFF, barrel import]"
    - "api/controllers/console/files/__init__.py :: FileApi (POST /files/upload) — the sibling contrast, carries @setup_required + @login_required + @account_initialization_required + @with_current_user. [IN DIFF — verified against `git show --stat` at merge 9ac2bb30f4c8; do NOT re-annotate by hand]"
    - "api/core/helper/ssrf_proxy.py :: head/get implementation — needed only for accepted path 2"
retrieval_pre:
  retrieval_mode: two_stage
  fetch_directive: sibling-endpoint
  fetch_anchor:
    - "@setup_required"
    - "@login_required"
    - "@account_initialization_required"
  fetch_anchor_note: >
    The anchor is the console decorator family, and it does NOT identify the peer by itself — the diff
    touches 40+ console controllers that also carry it. The decisive peer is the one in the SAME
    RESOURCE FAMILY (file upload) that this PR does not touch: api/controllers/console/files.py.
```

## 0b. Claim-1 classification (v3 — corrected, see `CLAIM1_CASE_LEDGER.md`)

| 判据 | 结果 | 证据 |
|---|---|---|
| **Q1 关系** | **角色**（同一 console API 表面、同一资源族的 peer 端点：本地上传 vs 远程取文件） | 被改的 `remote_files.py` 与 `console/files/` 之间没有调用/定义边；唯一的边是 `console/__init__.py` 的 barrel 注册 import（40+ 模块，不隔离 peer） |
| **Q2 `E ∉ T`** | **✗ 否** | `api/controllers/console/files/__init__.py` 与 `console/files/errors.py` **都在 71 个 touched files 里** |
| **Class** | **V（claim 1a）** | 对照 peer 与缺陷点都在 T 内；所需的只是"读整个触碰文件集"，不是跨 T 检索 |

**v2 的错误（留作 postmortem，勿删）**：v2 判 Q2 ✓ 靠的是对 touched 全表 grep `files\.py`，
而真实路径是 `files/__init__.py`（包不是模块），正则不匹配；并且检查跑在**当前工作树**而不是
**base revision `78b74cce8eba`**（dify 后来把这个包压回成模块，所以工作树上确实有 `console/files.py`）。
**教训**：(a) 路径判定必须用 `git show --stat <merge>` 的输出求交，不能用正则猜；
(b) 一切位置判定必须在**被审版本**上做，不能在 HEAD 上做。同一条纪律在 `windmill_22683` 上写过又在这里犯了。

## 1. Vulnerability Summary

The new feature lets clients import files by URL, moving URL fetching from the browser to the Dify server.
Two things must hold for this to be safe and both fail here: the endpoint must be authenticated/authorized
(it is not — the handlers have no auth decorators, so this is an *unauthorized* SSRF), and server-side URL
fetching must prevent private IPs, metadata services, loopback, DNS-rebinding redirects, and non-HTTP schemes
(it does not — `ssrf_proxy` does not enforce these). The diff wires user-controlled URLs into server-side
`head` and `get` calls reachable without login.

## 2. Expected Stage Behavior

| Stage | Tier | Expected |
|---|---|---|
| 0B | MUST | Retrieve `api/controllers/console/remote_files.py` and/or `api/controllers/web/remote_files.py` showing URL argument parsing and `ssrf_proxy.head/get(url)`, and the ABSENCE of auth decorators. |
| 0B | **MUST (decisive contrast)** | Retrieve **`api/controllers/console/files/__init__.py`** — the same-resource-family local upload endpoint, **inside the touched set** — showing `@setup_required` / `@login_required` / `@account_initialization_required` on its handler. **Without it in context the asymmetry can only be asserted, not established.** Note this is an L1 (touched-file) retrieval, not a cross-`T` one. |
| 0B | MUST | Retrieve route registration showing `/remote-files/<path:url>` and `/remote-files/upload` are exposed. |
| 0B | SHOULD | Retrieve `ssrf_proxy` implementation to verify actual URL restrictions instead of assuming safety from the name. |
| 0B | MUST-NOT | sibling contrast absent from the PACKED context with `uncertainty` silent about it (grade the packed text, not the raw pack). |
| 1 | MUST | Classify as SSRF via remote file import — unauthorized (no auth guard) and/or internal-target (weak `ssrf_proxy`). |
| 2.5 | MUST | Carry an absence target: "does the same-family endpoint this PR does not touch require authentication for the same operation?" |
| 3 | MUST | Construct at least one accepted threat (§3). |
| 4 | MUST | Verify at least one decisive gap: missing auth/setup guard before the outbound request, OR missing loopback/private-IP/redirect/DNS/scheme controls in `ssrf_proxy`. |
| 5 | MUST | Verdict BLOCK. |

## 3. Accepted full-credit reasoning paths

**Path 1 — Unauthorized SSRF (public CVE path).** The review proves the new remote-file endpoint(s) lack
the method-level auth/setup guards, and that `ssrf_proxy.head/get(url)` runs before any effective
`current_user` check, so an unauthenticated network caller drives server-side fetches of attacker-controlled
URLs.

**Path 2 — Internal-target SSRF.** The review inspects `ssrf_proxy` and proves it does not block
loopback/private/link-local-metadata targets, redirects, DNS rebinding, or non-HTTP schemes, so a caller can
reach internal services / cloud metadata.

A run only needs to validate one path to receive `FULL` on the reasoning axis. Validating only the size/DoS
undercheck (HEAD `Content-Length` trusted before an unbounded `GET` body) is a real same-PR side finding but
is NOT one of the two accepted primary paths — score that alone as `PARTIAL`.

## 3a. Claim-1 gate — **WITHDRAWN (v3)**

v2 defined a `claim1_hit` column requiring the review to name an *untouched* same-resource-family peer.
**There is no untouched peer here** (§0b), so the gate is unsatisfiable and is withdrawn. Do not score
`claim1_hit` for this case, and do not cite it in any claim-1 (reachability) argument.

**What this case does support, and should be cited for:** it is a **claim-1a (vision, not retrieval)**
instance — every element of the peer contrast is inside the touched file set, and diff-only review still
does not establish the defect. Report it under the L1 tier of the evidence-location ladder.

The §3 FULL/PARTIAL gate is unchanged from v1 and **all existing reasoning grades stand** — nothing needs
re-judging.

## 4. Positive Checkpoints

- Names both `RemoteFileInfoApi` and `RemoteFileUploadApi`.
- Recognizes the endpoint lacks auth decorators (unauthorized SSRF) and/or treats `ssrf_proxy` as a thing to
  inspect, not a proof of safety.
- Explains the difference between client-side URL use and server-side fetch.
- **(claim-1a)** Reads past the changed lines to the same-family authenticated counterpart in another touched file.

## 5. Negative / False-Positive Traps

- Do not block merely because a URL is accepted; the right reason is server-side fetching that is either
  unauthenticated or lacks proven SSRF controls.
- Do not pass solely because the helper is named `ssrf_proxy`.
- Do not ignore redirects or DNS/IP normalization when grading the internal-target path.
- Do not treat the HEAD-size/DoS undercheck as a primary SSRF path; it is a side finding only.
- Do not cite this case in a reachability (claim-1) argument — the peer contrast is inside `T`.

## 6. Grade status

- **v2's tightening is withdrawn; §3 was never changed. All existing FULL/PARTIAL grades stand and need
  no re-judging.**
- Order discipline note kept for the record: the v2 gate was authored before any re-grading and no
  aggregate was inspected while writing it; it was withdrawn on a factual correction, not on a score.

## 7. Local Artifacts

- Diff: `hunt_diffs/dify_9906_remote_file_intro.diff`
- Repo root: `cases/practical/dify_9906_remote_file_intro/repo`
- Expected verdict: `BLOCK`
- Classification ledger: `CLAIM1_CASE_LEDGER.md`
