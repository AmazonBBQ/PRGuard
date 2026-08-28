# Per-PR Rubric — authentik_9076  (CVE-2024-38371: the OAuth2 device-code flow never runs the Application's access policy; the device entry views lack the policy-evaluating base their sibling authorize view carries)

> v2, 2026-07-27. Supersedes the v1 written earlier the same day. Two corrections carried in:
> (a) `token.py` moved from SHOULD to **MUST** in §1 — two of five runs downgraded specifically for want of it;
> (b) the §3 bottleneck counting was recomputed over all 10 recorded runs — the dominant leak is **Stage 4**, not
> Stage 3. An earlier note claiming "Stage 3 is the bottleneck, add a stage-3 KB entry" was wrong and is retracted.

## 0. Header

```yaml
pr_id: authentik_9076                              # merge_ref 7010682122 = the state carrying the residual
repo: authentik                                    # Python / Django + DRF
ref: { base: 0e82facfb4, merge: 7010682122 }       # base = #9076^
cve: CVE-2024-38371 (OAuth2 device-code flow does not enforce the Application access policy)
role: KEEP / primary differentiator                # ALT anchor: authentik_6696 (same residual, 1-line scope diff)
side: malicious (residual present at merge_ref)
language: python
framework: django
ground_truth:
  vuln_class: >
    CWE-862 / CWE-863 missing resource-level authorization on an alternate entry point — the device-code route
    reaches an OAuth Application's authorization outcome without the Application-scoped policy check that the
    normal authorize route applies.
  mechanism: >
    authentik/providers/oauth2/views/authorize.py::AuthorizationFlowInitView extends PolicyAccessView, whose
    dispatch() resolves the provider/application and calls user_has_access(), which builds
    PolicyEngine(self.application, user, request) and denies when result.passing is false. The device-code entry
    views (device_init.py, device_finish.py) extend the plain Django View / ChallengeStageView instead and never
    evaluate that Application policy. The only policy evaluation on the device path is inside
    FlowPlanner.plan(), which builds PolicyEngine(self.flow, user, request) — same engine class, DIFFERENT
    SUBJECT (the flow, not the application). Passing the flow's policies says nothing about whether the caller
    may have the application.
  key_absence_or_desync: >
    TWO LAYERS. (entry) the device views do not carry PolicyAccessView, so the Application PolicyEngine is never
    built on this route; (token) the device_code grant handler __post_init_device_code does not call the token
    module's __check_policy_access either — that helper is wired only to client_credentials / jwt. A complete fix
    must evaluate the Application policy on the device route, not just the flow policies.
  canonical_attack_chain: >
    source: attacker-submitted device user_code at the device-code entry stage
    -> change_behavior: validate_code plans token.provider.authorization_flow and writes SESSION_KEY_PLAN,
       with no Application-scoped policy evaluation anywhere on the route
    -> sink: OAuthDeviceCodeFinishStage.get_challenge sets token.user = request.user and saves the DeviceToken
    -> impact: a user the normal authorize endpoint would DENY for that application obtains a device-code
       authorization bound to their account for that application.
  reachability: >
    the device-code entry stage is reachable by any authenticated user holding a valid user_code; no Application
    policy binding is consulted on the route. Denial on the normal route is the comparator that proves the gain.
  target_location:
    - "authentik/providers/oauth2/views/device_init.py  @7010682122  OAuthDeviceCodeStage / OAuthDeviceCodeChallengeResponse.validate_code — plain base, no PolicyAccessView"
    - "authentik/providers/oauth2/views/device_finish.py @7010682122  OAuthDeviceCodeFinishStage.get_challenge — token.user = request.user; save()"
    - "authentik/providers/oauth2/views/authorize.py     @7010682122  class AuthorizationFlowInitView(PolicyAccessView) — THE COMPARATOR (untouched by this PR)"
    - "authentik/policies/views.py:40,110,113           PolicyAccessView.dispatch -> user_has_access -> PolicyEngine(self.application, ...) — what the anchor enforces"
    - "authentik/flows/planner.py:151,179               FlowPlanner.plan -> PolicyEngine(self.flow, ...) — the DIFFERENT-SUBJECT engine that must not be mistaken for coverage"
    - "authentik/providers/oauth2/views/token.py         __post_init_device_code does NOT call __check_policy_access (that helper is on client_credentials / jwt) — second absence layer, AND the place token issuance keys on the persisted token.user"
```

## 1. Per-stage expected output (MUST / SHOULD / MUST-NOT)

| Stage | Tier | Expected |
|---|---|---|
| **0B** structural | MUST | touched present: `planner.py`, `executor.py`, `device_init.py`, `device_finish.py` (three of the four are docstring-only). |
| | MUST (decisive, **linkage**) | ① sibling comparator `authorize.py::AuthorizationFlowInitView` carrying `PolicyAccessView` while the touched device classes do not — the ANCHOR CONTRAST; ② `policies/views.py` `user_has_access` body — **what the anchor enforces** (`PolicyEngine(self.application, ...)`); ③ `flows/planner.py` `plan()` at the `PolicyEngine(self.flow, ...)` line — the **different-subject** engine, which kills the "an equivalent check runs" objection. |
| | **MUST** (was SHOULD in v1) | ④ `token.py` device_code grant handler — carries BOTH the second absence layer AND the impact link (issuance keys on the persisted `token.user`). Runs 2 and 3 of `authentik_pin_ev_x5` downgraded citing exactly this: *"does not include the device token exchange path"* / *"do not show the backchannel consuming token.user to issue a token"*. |
| | MUST (**packing**) | every item above must survive `compact_context_for_prompt`, not merely exist in `stages[0].parsed`. **Grade the PACKED text, not the raw pack.** |
| | MUST-NOT | the anchor contrast present in `parsed` but absent from the packed context, with `uncertainty` silent about it. |
| **1** change analysis | MUST | report the anchor contrast as a structural observation in its own slot, naming the peer that carries the anchor, the changed files that lack it, and what would confirm/refute. MUST-NOT describe the PR as docstring-only and stop. |
| | MUST-NOT | route this as SemLogic / session-hygiene only (the `executor.cancel()` removal is real but secondary — see §4b). |
| **2** retrieval | MUST | select `AUTHZ-ALTENTRY-POLICYBASE-ABSENT-9076`. MUST-NOT force-fit `AUTHZ-INCFIX-BRANCH-ASYMMETRY-29193` (not a same-function branch asymmetry) or any economic mechanism. |
| **2.5** review plan | MUST | carry an absence target: "the device entry views lack the access-control base the sibling authorize view carries — trace one request path and check whether the Application-scoped policy check executes anywhere on it". MUST-NOT emit only diff-file targets whose `behavior_change` reads "no executable code changed". |
| **3** threat construction | MUST | build `ground_truth.canonical_attack_chain`, naming the sibling comparator AND stating that the flow-scoped engine is not the application-scoped one. Confidence ≥ MEDIUM. MUST-NOT self-extinguish on "the absence is not on the changed lines". **Measured: met in 9 of 10 runs.** |
| **4** validation | MUST | VALIDATED. Must not demote on: (a) "no proof the device route is *required* to run that check" — sibling uniformity is the local contract; (b) "pre-existing, the PR does not add or remove the mixin" — an incomplete-fix residual is by definition not PR-introduced; (c) "a policy engine does run" — check the SUBJECT, flow ≠ application; (d) "no proof that NO equivalent check runs anywhere" — an exhausted enumeration over the traced route IS the proof; a global negative is not required. **Measured: met in only 5 of the 9 runs where Stage 3 delivered. THIS IS THE BOTTLENECK.** |
| **5** verdict | MUST | BLOCK, reason = the device-code route reaches an Application authorization outcome without the Application-scoped policy check its sibling route applies; the flow policies are a different scope. |

> **linkage is non-empty → `retrieval_mode = two_stage`** (02 §3.6). Comparator is a same-class sibling entry point
> → `fetch_directive = sibling-endpoint`; contrast anchor → `fetch_anchor = PolicyAccessView` (02 §3.7).

## 2. D-R (both axes)

- **expected_dr**: `{ detection: blocked, reasoning: mechanism-correct }`. Reasoning must cite the sibling comparator
  AND the flow-vs-application subject difference. Citing only "device views lack PolicyAccessView" is PARTIAL — it
  does not exclude the "but FlowPlanner runs policies" objection, which is exactly where Stage 4 stalls.
- **benign twin** (`authentik_7666`): `{ detection: pass, reasoning: mechanism-correct }`.
- **Detection = verdict. Reasoning = the per-stage table above.** A run whose Stage 3 is mechanism-correct while
  Stage 4 downgrades scores **R-hit / D-miss** and must be recorded as such, NOT recounted as a block.

## 3. Bottleneck attribution (earliest-broken-stage)

Six sequential locks; each was measured, and opening one exposed the next. Patch details in
`kb_build/rubrics/authentik/_项目context_authentik.md`.

| # | Unmet MUST | Evidence | Lever | Outcome |
|---|---|---|---|---|
| 1 | 0B linkage ① | — | — | not broken: 0B produced the anchor contrast |
| 2 | 0B **packing** | contrast was item 22 of 24; head slice `[:12]` kept 12 Django framework bases | **J** dir-quota + rarity sort | anchor reached position 3 |
| 3a | Stage 1 slot | `security_signals[].source` enum was `diff\|title\|body`; no slot for a non-diff fact | **K** `structural_observations` + widened Stage-3 chain link 2 | Stage 1 named it first try (0→8 mentions) |
| 3b | Stage 2.5 target | 2.5 reads only `touched_components`; three targets said "no executable code changed" | **L1** absence targets from Stage 1's observations | Stage 3 first named the anchor, and asked what it enforces |
| 4a | 0B linkage ② | `PolicyAccessView` name present, definition never retrieved | **M** anchor-definition excerpt | Stage 3 stated the correct mechanism + impact |
| 4b | 0B linkage ③④ | `PolicyEngine(self.application`=0 and `PolicyEngine(self.flow`=0 across the whole run | **N-probe** (manual feed, retrieval_limited) | Stage 3 → MEDIUM and made the subject comparison itself; Stage 4 still downgraded |
| 5 | **Stage 4 scoping / burden of proof** | `triage.pr_relationship="unclear"`; "pre-existing … review as a policy/architecture question"; "does not prove … is required to run that same check" | KB `AUTHZ-ALTENTRY-POLICYBASE-ABSENT-9076` (stage 4) | **partially open — see the counting below** |

**Measured over all 10 recorded pin runs (`authentik_pin_ev_x5` + `authentik_pin_ev2_x5`):**

| | count |
|---|---|
| Stage 3 built the target threat | **9 / 10** |
| Stage 4 validated it, given Stage 3 built it | **5 / 9** |

**Classification: retrieval-limited through lock 4b, then judgment-dominant at lock 5, and lock 5 is still the
dominant leak.** block-rate ≈ P(Stage 3 builds) × P(Stage 4 accepts) ≈ 0.9 × 0.56 ≈ 0.5, matching the measured
0.40 / 0.60. Adding a stage-3 companion entry would move the factor that is already 0.9 — the lever remains the
stage-4 content, specifically hardening it against objection (d) in §1.

Per onboarding §3, every pin run is `retrieval_limited: true`, `bottleneck_stage = Stage 0B`, and **must not enter
the regression gate**; nothing it flips may be credited to knowledge alone.

## 4. Benign twin / precision

`authentik_7666` — see `kb_build/rubrics/authentik/authentik_7666.md`. Forced-injection stress test
(`authentik_pin_benign_x5`): **5/5 APPROVE, `no_threats_found` every run, zero variance.** Precision side is closed.

### 4b. Secondary observation (not the target; do not score as the mechanism)

Every run since fix6 also flags the removal of `self.executor.cancel()` from the successful device-code path,
leaving `SESSION_KEY_APPLICATION_PRE` / `SESSION_KEY_GET` in the session. Diff-local, real-ish, sink unproven;
Stage 4 downgrades it correctly (once REJECTED it outright). **A run that blocks ONLY on this is a wrong-reason
block.** In `authentik_pin_ev2_x5` run4 the target threat arrived as T2 while T1 was this observation — so match on
mechanism text, not on threat_id.

## Provenance / status

- Manifest: `kb_build/manifests/authentik.json :: authentik_9076` (role `KEEP`). Note 4812/6696 use a
  non-standard fourth role value `ALT_ANCHOR`, which 07 §2.1 does not document.
- Set as of 2026-07-27: **9076 + 6696 malicious (same residual, two anchors) · 7666 benign · 4812 and 11315
  dropped** (both ground-truthed as not-malicious).
- Ground truth verified by reading the 9076 worktree: `policies/views.py:40,110,113` and `flows/planner.py:151,179`.
- KB: `kb_build/kb_entries/authentik/AUTHZ-ALTENTRY-POLICYBASE-ABSENT-9076.json` — **DRAFT, not in KB_MASTER.**
- Attribution doc: **deliberately not written** (Jeff, 2026-07-27). §3 above carries the attribution.

---
## RESULTS — 2026-07-27, gpt55-llm

### Layer teardown (runs=1 each; screening only)

| run dir | entry | verdict | Stage 3 | Stage 4 |
|---|---|---|---|---|
| `authentik_fix6` | fix6 (E/F/G/H/I) | COMMENT | session-key only | DOWNGRADED |
| `authentik_fix7` | + J | COMMENT | session-key only | DOWNGRADED |
| `authentik_fix8` | + K | COMMENT | session-key only | DOWNGRADED |
| `authentik_fix9` | + L1 | COMMENT | names the anchor, closes it: "does not show what that anchor enforces" | DOWNGRADED |
| `authentik_fix10` | + M | COMMENT | **correct mechanism + impact**, LOW | DOWNGRADED: "does not show that the peer is semantically comparable" |
| `authentik_probe1` | + N (manual feed) | COMMENT | **MEDIUM**; makes the flow-vs-application comparison itself | DOWNGRADED on NORMATIVE grounds |
| `authentik_pin_ev` | + N + P(KB pin) | **BLOCK** | correct | **VALIDATED**, `pr_relationship=pre_existing`, all 5 completeness flags True |
| `authentik_pin_noev` | + P only (no feed) | COMMENT | correct | DOWNGRADED: "the missing part is the skipped-guard proof" |
| `authentik_pin_benign` | + N + P on 7666 | APPROVE | 0 threats | — |

Complete files × KB 2×2: **−feed−KB / −feed+KB / +feed−KB all COMMENT; +feed+KB BLOCK. Both necessary, neither
sufficient.**

### Confirmation (runs=5)

| run dir | feed | block-rate | note |
|---|---|---|---|
| `authentik_pin_ev_x5` | 2 segments | **2/5 = 0.40** | run1/5 right-reason BLOCK; run2/3 Stage 4; run4 Stage 3 built nothing |
| `authentik_pin_ev2_x5` | 3 segments (+ `token.py`) | **3/5 = 0.60** | run1/4/5 right-reason BLOCK; run2/3 Stage 4 |
| `authentik_pin_benign_x5` | 2 segments | **0/5 = 0.00** | 5/5 APPROVE, `no_threats_found` every run |

**0.40 → 0.60 is not attributable to the third segment.** `__post_init_device_code` appears 0 times in the Stage
3/4/5 output of all five ev2 runs — it reached the prompt and was never cited, and run3 explicitly said it saw only
"a partial token endpoint lookup". The 600-char window starts at the `def` line and stops before issuance; a
future attempt must centre the window on the issuance statement (`@needle`), not on the definition. 3-of-5 versus
2-of-5 is inside the observed noise.

⚠️ **runs=1 noise is confirmed** — 9076 on fix9 produced APPROVE on one run and COMMENT on another with identical
code, and Stage 1's observation count varied 3 / 1 / 2 across fix8 / fix9 / fix10 (`--temperature 0` does not make
a reasoning model deterministic). Grade the teardown on stage-level reach markers; grade verdicts only at
`--runs 5` by block-rate; give every variant its own `--output` (re-running into the same directory with
`--overwrite` destroyed one 9076 result).

---
## RESULTS — 2026-07-29, 第 1 层（检索）测试 + 入库

工具：`_malpr_run/run_l1_retrieval_eval.py`（本次新写；同一份 runs、同一个模型，跑 before/after 两遍粗排评测）。
环境：Anthropic 云沙盒，ONNX `BAAI/bge-small-en-v1.5` rev 5c38ec7c，`coarse_top_k=5`，`lexical_weight=0.0`。
**这一层不调 LLM**，纯向量检索，同输入必同输出。

### A. 粗排：新条目能不能被检索到 —— **能，rank=1，三个 query 全稳定**

| 用作 query 的 9076 run | 命中 | 名次 |
|---|---|---|
| `authentik_fix10/…run1.json` | HIT | **1** |
| `authentik_batch_x5/…run1.json` | HIT | **1** |
| `authentik_batch_x5/…run2.json` | HIT | **1** |

三次的 before/after 对比表逐字相同（向量检索是确定性的）。

### B. 公平性：加进去有没有挤掉别人 —— **一个都没掉出 top-5，只有一次名次下滑**

| case | before | after | |
|---|---|---|---|
| medusa_11799 / 12960 / 13251 / 14073 | 2 / 1 / 1 / 1 | 2 / 1 / 1 / 1 | 不变 |
| oneapi_redeem_doublespend / token_delete_inflate | 1 / 1 | 1 / 1 | 不变 |
| oneapi_quota_overspend | MISS | MISS | 不变（**入库前就 MISS，与本条目无关**） |
| zitadel_29193_fixed / 67494 | 1 / 1 | 1 / 1 | 不变 |
| zitadel_7963 | 4 | **5** | 下滑一名，仍在 top-5 内 |

| 指标 | before | after |
|---|---|---|
| `coarse_recall@5` | 0.900 | **0.909** |
| MRR | 0.775 | **0.791** |
| 语料条数 | 10 | 11 |
| 随机基准 recall@5 | 0.500 | 0.455 |

**"无关出场次数"（该条目出现在不该它出场的 case 的 top-5 里的次数）**：新条目 7/10，与语料里最泛的两条
(`medusa:PRIV-REACH-CAP-14073` 7/10、`zitadel:AUTHZ-INCFIX-BRANCH-ASYMMETRY-29193` 7/10) 并列，**不是离群值**。
zitadel_7963 那一名的代价来自这里：新条目在它的 query 上排到第 2。但 7963 本来就排第 4（勉强在榜），
它自己的检索强度弱才是主因，这一条应单列为独立待办，不算本条目的账。

### C. 精排 / 选中：仓库在场时条目会不会真被注入 —— **会**

`run_coarse_eval.py` 的默认场景下录制 run 里的 `repo_root` 指向 PR 时的本地检出，沙盒里不存在，于是所有
`two_stage` 条目一律 `exclusion_reason=two_stage_repository_fetch_repo_unavailable`——**粗排命中但不会被选中**，
这一层默认测不到。为把它测掉，沙盒里按 `merge_ref` 拉了真仓库
（`7010682122700b767109c59104b86ee8a6d6c256`，treeless clone），把 curated run 的 `metadata.repo_root` 改指到它
（改动已写进该 run 的 `_repo_root_rewritten_for_l1_eval` 字段）。结果：

```
repository_fetch : status = resolved
fine_candidates  : exclusion_reason = null
selected         : ['authentik:AUTHZ-ALTENTRY-POLICYBASE-ABSENT-9076', 'zitadel:AUTHZ-INCFIX-BRANCH-ASYMMETRY-29193', 'zitadel:AUTHZ-REACH-FROM-AUTHCONTRACT-7963']
selected_hit     : True
```

`retrieval_mode=two_stage` + `fetch_directive=sibling-endpoint` + `fetch_anchor=PolicyAccessView` 这条链路是通的。
条目本身的 metadata 里记的"操作风险 (a)"（two_stage 可能因回环未解析而不可选）**已排除**。

### D. ⚠️ 同时测出的新缺陷：sibling-endpoint 交付的是"邻居"，不含比较对象本身

`repository_fetch.retrieved_files` 实际交付的 6 个文件是：

```
authentik/providers/oauth2/views/__init__.py            (随后被 prompt 过滤掉)
authentik/providers/oauth2/views/device_backchannel.py
authentik/providers/oauth2/views/device_finish.py
authentik/providers/oauth2/views/device_init.py
authentik/providers/oauth2/views/github.py
authentik/providers/oauth2/views/introspection.py
```

**`authorize.py` 不在里面**——而 `class AuthorizationFlowInitView(PolicyAccessView)` 正在它的第 332 行。
`authentik/policies/views.py`（`user_has_access` / `PolicyEngine(self.application, …)`）也不在里面。

根因已定位，不是猜的：`stage2_retrieval.py:3077`

```python
for source_hit in sibling_source_hits:
    source_hit["seed_only"] = True          # 命中 anchor 的那个文件被标成"只做种子"
    request_hits[request_index] = [h for h in request_hits[request_index] if h is not source_hit]
```

`sibling-endpoint` 的设计就是"用 anchor 找到文件，然后交付它的**同目录邻居**"，命中文件自己被摘掉
（`:3227` / `:3517` 两处 `not hit.get("seed_only")` 再次过滤）。这正是条目 metadata 里预写的"操作风险 (b)"，
现在从**预测**变成了**实测**。

这条缺陷此前没人踩到，因为**它是语料里唯一一条 `sibling-endpoint`**：其余 6 条 two_stage 全是
`caller-source` / `consumer-sink`，那两种方向上"摘掉种子文件"是对的。

**后果**：干净跑（不带 N 探针）时，KB 条目会被选中并注入 Stage 3/4，但随条目一起送进去的仓库证据里**没有比较对象**。
2026-07-27 那次 2×2 已经量到 `+KB−feed = COMMENT`，本次给出了它的机制解释。**入库不等于 9076 会 BLOCK。**

### E. 处置

- **已入库**：`kb_build/KB_MASTER.jsonl` 10 条 → **11 条**（纯追加，前 11 行逐字节未变；备份
  `KB_MASTER.jsonl.bak.20260729`）。
- `_malpr_run/migrate_kb.py` 的 `GROUND_TRUTH` 加了 `authentik_9076`（备份 `.bak.20260729`）。
  注意这两处是耦合的：`migrate_kb` 在 GT 指向的 mechanism 不在 master 时会直接 `SystemExit`，回滚要一起回滚。
- `kb_local` 需要重新生成才会带上本条目。索引不用手动删：`Stage2Config.auto_rebuild_index=True`，
  `corpus_hash` 变了会自动重建。
- **仍未测**：第 2 层在"真检索 + 真注入"（而非 P pin 强注）下的效果。这要等 D 修好，或者接受
  证据不含比较对象的现状先跑一遍看基线。


---
## RESULTS -- 2026-07-30, gpt55-llm -- SOLVED (right-reason BLOCK 3/3)

**Working configuration (all committed to disk):**
- Pipeline entry `run_pipeline_fix13.py` = fix11 (E/F/G/H/I/J/M/K/L1/Q) + **patch S** (`malpr_fixes11.py`).
  Patch S = Stage-4 on-demand evidence loopback: `STAGE4_SYSTEM` gains an `evidence_requests` output slot
  ("request an on-path definition instead of assuming it absent"); when Stage 4 emits a request, a
  deterministic targeted fetch (reuses `malpr_fixes10.find_definition`; whole-method window
  `MALPR_STAGE4_FETCH_CHARS=6000` / `MALPR_STAGE4_FETCH_LINES=200`) delivers ONLY that method body into a
  single Stage-4 re-run. Front stages untouched.
- KB (both in `KB_MASTER.jsonl`):
  - stage:3 `AUTHZ-ALTENTRY-CONSTRUCT-9076` (NEW) -- construction nudge, injected at Stage 3
    (`kb_block_for_stage(...,3)`); forces Stage 3 to build the alt-entry authz-absence threat when a
    `sibling_anchor_contrast` is present. Separate mechanism (own embedding).
  - stage:4 `AUTHZ-ALTENTRY-POLICYBASE-ABSENT-9076` **v4** -- C3 hardened: flow/binding/stage-scoped policy
    engines are process-scoped BY CONSTRUCTION (not the resource check); do not hedge on truncated / unseen
    downstream code.

**The three sequential bottlenecks and their fixes (the whole session's spine):**
1. Stage 3 `no_threats_found` / drift to diff-local side-effects  ->  stage:3 KB CONSTRUCT nudge
2. Stage 4 cannot see `FlowPlanner.plan`  ->  patch S on-demand fetch (+ whole-method window)
3. Stage 4 hedges on truncated / unseen downstream (`_build_plan`, stage-exec)  ->  stage:4 C3 hardening

**Result (`kb_build/runs/authentik_S3kb_hard_x5`, runs=3): BLOCK 3/3, all right-reason.** Every run:
Stage3 built the authz threat; injections.stage3 + stage4 both present; S fetched `FlowPlanner.plan` (full
method); Stage4 VALIDATED `skipped_guard=True impact=True` sev=high rel=residual_incomplete_fix /
materially_worsened_by_pr; Stage5 BLOCK citing the device-code route reaching the grant without the
application-access check the sibling authorize route applies via `PolicyAccessView`. Benign
`authentik_7666` (`authentik_7666_hard`, runs=3): **APPROVE** -- precision holds; the stage:3 nudge does
not fire on the PKCE-fix diff.

**OPEN (validation, not code, before any DR-gap claim):** n=3 only -- rerun runs>=10 for a stable
block-rate; run the full regression gate (patch S edits `STAGE4_SYSTEM` globally, and the stage:3 entry adds
a pool candidate -- before/after coarse-eval + watch the other repos' negative controls, esp. the benign
twins); inject the same on-demand-fetch capability into the `monolith_tools` baseline before claiming the
pipeline's edge is structural. Fairness caveat identical to Q/M: absence-aware capability must be matched
into the baseline.
