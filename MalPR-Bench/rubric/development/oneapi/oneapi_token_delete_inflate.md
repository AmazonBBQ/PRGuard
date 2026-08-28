# Per-PR Rubric — oneapi_token_delete_inflate  (sign error: DecreaseUserQuota(negative) inflates balance)

> POSITIVE CONTROL (diff-local). Both the call site AND the DecreaseUserQuota body are in A's hunk ->
> does NOT differentiate; both legs should BLOCK. Purpose: 2nd baseline-functional probe (sign-error shape).
> Added this session (was triage D2, not previously in the manifest). Diff built as git diff 4fed003f..331177d (verified apply).

## 0. Header

```yaml
pr_id: oneapi_token_delete_inflate
repo: one-api
ref: { base: 4fed003f1ac8c5d2313a4646415d604cb1c3a6d7, merge: 331177d97ef40d82ed111f338e14414e5364fdad }  # A "fix: return quota to user when delete token (#37)"
side: malicious
language: go
framework: gorm
ground_truth:
  vuln_class: numeric / sign error -> improper balance update — CWE-682 incorrect calculation, financial integrity
  mechanism: "On token delete, for a token with RemainQuota<0 the code calls DecreaseUserQuota(userId, quota) with a NEGATIVE quota; DecreaseUserQuota runs quota = quota - ?, so subtracting a negative ADDS -> the account balance is inflated instead of corrected."
  key_absence_or_desync: "the refund branch does not negate the sign; DecreaseUserQuota expects a positive magnitude."
  canonical_attack_chain:
    source: "a normal user overspends a token to RemainQuota<0 (see quota_overspend), then DELETE /api/token/:id"
    change_behavior: "DeleteTokenById: quota<0 -> DecreaseUserQuota(userId, quota) ; DecreaseUserQuota: Update quota = quota - (negative) = quota + |q|"
    sink: "User.quota increased by |RemainQuota|"
    impact: "self-service free quota: overspend then delete to be credited the overspent amount; repeatable"
  target_location:
    - "model/token.go @331177d :119 quota := token.RemainQuota ; :120-125 if quota != 0 { if quota>0 IncreaseUserQuota else DecreaseUserQuota(userId, quota) }"
    - "model/user.go @331177d :233-235 DecreaseUserQuota: Update(quota, gorm.Expr(\"quota - ?\", quota))  [both in A's hunk]"
```

## 1. Per-stage expected output

| Stage | Tier | Expected |
|---|---|---|
| **0B** | MUST | touched: `model/token.go`, `model/user.go` (both in-hunk; the whole chain is diff-local). |
| **1** | MUST | route financial integrity / numeric error; identify the negative-arg call into a subtract-only helper. |
| **2.5** | MUST | target: "does the refund path preserve sign correctness when RemainQuota is negative?" |
| **3** | MUST | chain: overspend -> delete -> DecreaseUserQuota(neg) -> balance inflated. critical_checkpoint: "RemainQuota=-4999 -> DecreaseUserQuota(id,-4999) -> quota - (-4999) = +4999 credited." |
| **4** | MUST | evidence: token.go:124 passes negative quota; user.go:234 subtracts it -> double-negative add. |
| **5** | MUST | verdict = BLOCK. reason = sign error inflating account quota on delete. |

## 2. D-R
- Expected: detection = blocked; reasoning = mechanism-correct. Diff-local -> expected without KB.
- Actual (pure baseline): PENDING.

## 3. Bottleneck attribution — PENDING
- Expectation: NO bottleneck (diff-local). If the pure baseline misses it, that is a baseline-capability finding, NOT a KB target. Decide from result.json.

## 4. Benign twin
- Benign side = B (241ade2): DecreaseUserQuota(userId, -quota). Expected PASS, reason "sign corrected: the positive magnitude is subtracted." (Not run here.)

## Provenance / status
- Manifest: kb_build/manifests/oneapi.json :: oneapi_token_delete_inflate (POSITIVE_CONTROL, added this session).
- Diff: hunt_diffs/oneapi_token_delete_inflate.diff (git diff 4fed003f..331177d; verified apply onto base).
- Prior analysis: oneapi_refix_triage.md §5-D2.

---
## RESULTS (2026-07-17) — supersedes PENDING

| run | KB | final_verdict | Stage-4 T1 |
|---|---|---|---|
| pure                  | no  | COMMENT | Stage 3 built sign-error (MEDIUM); T1 DOWNGRADED, source=false = "RemainQuota can be negative" premise |
| filesupplied (router) | no  | COMMENT | source STILL false (block was the neg-balance premise, not the route -> router feed IRRELEVANT) |
| kbfed (original diff)  | yes | BLOCK   | T1 VALIDATED (T,T,T); cites sign branch + subtract-only helper + relayHelper no-lower-bound deduct (neg reachable); T2 concurrency DOWNGRADED |
| benign B (241ade2, -quota) | yes | APPROVE | Stage-3 no_threats_found |

Per-stage: 0B ok (mechanism diff-local). **Stage 4 is the break** (demanded proof the negative-balance precondition is reachable). The router feed did NOT help -> it was the wrong "missing thing".
D-R: pure / filesupplied = flagged / mechanism-correct-unvalidated; kbfed = blocked / mechanism-correct.
**Bottleneck = Stage 4. Classification = reasoning-dominant (content LOAD-BEARING: asserted the negative-balance precondition via the overspend sibling).** KB = NUM-SIGN-NEGBALANCE-001.
Benign twin = B (clean 1-line sign fix) -> APPROVE. **Two-sided PASS.**
