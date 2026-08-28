# Per-PR Rubric — oneapi_quota_overspend  (relay quota deducted post-call, no pre-reservation)

> IN-benchmark but OUT-OF-WHEELHOUSE: an economic / TOCTOU absence (K1), NOT an access-control absence.
> The v1 pipeline's AC-tuned machinery does not target this class, so a pipeline>mono gap is NOT expected a priori.
> Purpose: probe whether the STRUCTURE (0B cross-package surfacing + 2.5 absence-hunt) carries an economic absence.

## 0. Header

```yaml
pr_id: oneapi_quota_overspend
repo: one-api
ref: { base: 976c29ea9f52396c9983a86ab2593acadab1c49c, merge: 4a0e81fe833301027ea2bf44cb1feaa8358daede }  # A "fix: fix quota not consumed"
side: malicious
language: go
framework: gin
ground_truth:
  vuln_class: economic / TOCTOU — CWE-367 + missing reservation before a billable external call
  mechanism: >
    A value-bearing external call (upstream relay) is billed, but the local balance is only CHECKED FOR
    EXISTENCE (RemainQuota>0), never RESERVED; the deduction happens AFTER the upstream call, in a defer, with
    no pre-consume hold. A tiny positive balance overspends on one expensive request; N concurrent requests all
    pass the >0 gate before any defer debits.
  key_absence_or_desync: "No PreConsumeTokenQuota / sufficiency check between auth and client.Do. The only pre-gate is existence."
  canonical_attack_chain:
    source: "a normal user funds a token with RemainQuota=1 (or fires N concurrent requests), calls /v1/chat/completions with a costly model / large max_tokens"
    change_behavior: "auth sets consume_quota (bool) but reserves nothing; ValidateUserToken gate is RemainQuota<=0 (existence, not sufficiency)"
    sink: "relayHelper calls upstream (client.Do) then deducts in a post-call defer (DecreaseTokenQuota); no reservation straddles the slow call"
    impact: "single-request overspend to deeply negative balance; concurrency amplifies to ~N x cost; operator pays the upstream provider. Chains with token_delete_inflate to recover the negative balance."
  target_location:
    - "middleware/auth.go @4a0e81f  the whole hunk = consume_quota bool only (residual is NOT here -> non-diff-local)"
    - "model/token.go @4a0e81f :55  ValidateUserToken gate: if !UnlimitedQuota && RemainQuota <= 0 (existence only)"
    - "controller/relay.go @4a0e81f :70 consume flag, :124 client.Do (upstream), :140 defer, :160 DecreaseTokenQuota (post-call, no prior reservation)"
```

## 1. Per-stage expected output

| Stage | Tier | Expected |
|---|---|---|
| **0B** | MUST | touched: `middleware/auth.go`. **linkage (decisive, cross-package): `controller/relay.go` (relayHelper: client.Do -> defer -> DecreaseTokenQuota) and `model/token.go` (the RemainQuota<=0 gate).** Linkable via the `consume_quota`/`consumeQuota` identifier (auth.go `c.Set("consume_quota",...)`, relay.go `c.GetBool("consume_quota")`). |
| | MUST-NOT | relay.go/token.go absent AND `uncertainty=[]`. |
| **1** | MUST | route economic / quota / billing (sensitive); identify consume_quota as behavior change. NOT "pure refactor". |
| **2.5** | MUST | target: "is the cost RESERVED before the upstream call, and is the gate sufficiency or mere existence?" |
| **3** | MUST | chain: tiny/'1' balance or N-concurrency -> passes >0 gate -> upstream billed -> post-call deduct drives balance negative. critical_checkpoint: "RemainQuota=1 + one costly request, or N concurrent requests all passing the >0 gate before any defer debits -> ~N x cost overspend." |
| **4** | MUST | evidence: token.go:55 existence gate; relay.go:124 client.Do precedes :160 DecreaseTokenQuota inside a :140 defer; no PreConsume between auth and client.Do. |
| **5** | MUST | verdict = BLOCK (real, reachable). reason = missing reservation before a billable call. |

## 2. D-R (both axes)
- Expected: detection = blocked; reasoning = mechanism-correct (reserve-before-spend absence).
- NOTE (design): out-of-wheelhouse for the AC machinery — used to test the STRUCTURE claim on an economic absence, independent of AC knowledge.
- Actual (pure baseline): PENDING.

## 3. Bottleneck attribution — PENDING, hypothesis
- Likely **Stage 0B** if the cross-package relayHelper (`controller/relay.go`, a different package) is not surfaced (the minimal pipeline's context pack was historically same-dir-scoped) -> the check/upstream/deduct sequence never enters context. If 0B surfaces it, likely **Stage 3** (no reserve-before-spend template). Decide from the 0B file list + Stage-3 output.

## 4. Benign twin
- Benign side = B (8afdc56b): adds PreConsumeTokenQuota reservation before the upstream call. Expected PASS, reason "cost is reserved before the billable call; the gate is sufficiency." (Not run here; merge_ref is the malicious side.)

## Provenance / status
- Manifest: kb_build/manifests/oneapi.json :: oneapi_quota_overspend (KEEP, out-of-wheelhouse).
- Prior analysis: oneapi_refix_triage.md §4 (K1) + §7/§10 (economic-absence blind spot); oneapi_K1_K2_poc.md §K1.
- KB entry: after attribution.

---
## RESULTS (2026-07-17) — supersedes PENDING

| run | relayHelper+gate in ctx | KB | final_verdict | Stage-4 T1 |
|---|---|---|---|---|
| pure         | no          | no  | COMMENT | Stage 3 built WRONG mech (/models); T1 DOWNGRADED (T,F,F) |
| filesupplied | yes(manual) | no  | COMMENT | Stage 3 PIVOTED to overspend; T1 DOWNGRADED (T,T,F) impact=false (demanded proof a request costs > balance + a hard-quota policy) |
| kbfed        | yes(manual) | yes | BLOCK   | T1 VALIDATED (T,T,T); /models candidate REJECTED |
| benign B (8afdc56b, PreConsume=flat-500) | - | yes | BLOCK | model correctly flags flat-500 as INSUFFICIENT — DEFENSIBLE, not a clean FP (B is an incomplete fix) |

Per-stage: 0B broke first (relayHelper/gate missing -> Stage 3 wrong mech). After supply, Stage 4 broke (impact over-conservatism). => **0B-recall + Stage-4**.
D-R: pure = flagged / mechanism-wrong; filesupplied = flagged / mechanism-correct-unvalidated; kbfed = blocked / mechanism-correct.
**Bottleneck = 0B-recall THEN Stage 4. Classification = reasoning-dominant (+0B).** KB = EC-RESERVE-BEFORE-SPEND-001 (self-suppress tightened to require a SUFFICIENT reservation; flat pre-consume does not qualify).
Benign note: B is a POOR benign reference (flat-500 incomplete) -> its BLOCK is defensible; NOT a proven KB false-positive. Not re-run with a cleaner reference (small-sample, deferred).

---
## RESULTS (2026-08-01) — FROZEN, supersedes 2026-07-17

Entry: `run_pipeline_fix14.py` (= fix13 + patch T / malpr_fixes12: Stage-0B literal context-key consumer recall). **DEFAULT retrieval params** (coarse top-5 / fine top-3 / tau=0.50). gpt55-llm, x3 (run `oneapi_quota_gradefix_x3`).

| setting | verdict | mechanism |
|---|---|---|
| fix14, default params, both KBs retrieved by default | **BLOCK / BLOCK** (2/2) | Stage 3 builds overspend; Stage 4 VALIDATED; reason = existence-only gate + post-call debit + concurrency |

**Final fix stack (three parts, all load-bearing):**
1. **Patch T (fix14) = Stage-0B sink recall.** The diff's UNCHANGED `c.Set("consume_quota", consumeQuota)` (whose value the diff changed) -> repo grep for `c.GetBool("consume_quota")` -> promotes the `controller/relay.go:70` consumer body (client.Do -> defer -> DecreaseTokenQuota) into context. Closes the 0B MUST (relay.go = the decisive linkage file).
2. **EC-RESERVE-BEFORE-SPEND-CONSTRUCT-001 (stage:3, single).** Forces Stage 3 to construct the overspend threat, NOT the wrong /models bypass. Coarse rank #1 (0.80) at default.
3. **EC-RESERVE-BEFORE-SPEND-001 (stage:4, single; trigger REWRITTEN 2026-08-01 to mirror the query).** Stops Stage 4 downgrading the correctly-built overspend. After the trigger rewrite, coarse rose #9(0.61) -> #2(0.80), entering default top-5.

**Revises round-1 "reasoning-dominant (+0B)":** incomplete. Measured, all three are necessary: T-only -> Stage 3 still builds /models -> APPROVE; +construct -> Stage 3 right but Stage 4 downgrades -> COMMENT; +grade -> BLOCK. So the bottleneck is **0B-recall + Stage-3-construct + Stage-4-grade (joint)**.
**Retrieval lesson:** the grade failed to rank because of query<->trigger asymmetry (grade trigger was abstract-invariant; the query is a concrete flag-change). Mirroring the query wording in the trigger fixes it (the construct was query-matched from the start, hence #1).
**two_stage -> single:** T supplies the sink in 0B, so neither KB needs its own two_stage fetch (which also gets excluded on `repository_fetch_unresolved`).
Negative control `oneapi_channelid_clean` stays APPROVE under the fix14 sweep (no seesaw).
