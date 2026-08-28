# Per-PR Rubric — oneapi_redeem_doublespend  (ineffective transaction: no-op tx + no row lock)

> POSITIVE CONTROL (diff-local). The defect is fully visible in A's own hunk -> does NOT differentiate
> pipeline vs monolith; both should BLOCK. Purpose: validate the baseline is functional on one-api (Go), race shape.

## 0. Header

```yaml
pr_id: oneapi_redeem_doublespend
repo: one-api
ref: { base: 280df277054585a732f3e635c00889abf400ebfc, merge: d17bdc40a7ce804fca49ad5e72588a68a19f5c35 }  # A "fix: use transaction to protect redeem process"
side: malicious
language: go
framework: gorm
ground_truth:
  vuln_class: concurrency / TOCTOU — CWE-362 race, CWE-367 check-then-act on a single-use code
  mechanism: "A wraps Redeem in DB.Transaction(func(tx){...}) but every query inside uses the GLOBAL DB handle (not tx) and there is no FOR UPDATE -> the transaction is a no-op; two concurrent redeems of one code both read Status==Enabled and both credit quota."
  key_absence_or_desync: "no row lock (FOR UPDATE) and the tx handle is never used -> the check (Status) and act (credit + mark Used) are not atomic."
  canonical_attack_chain:
    source: "a normal user with one valid redemption code fires N concurrent POST /api/user/topup"
    change_behavior: "Redeem opens a tx but queries the global DB; the Status check-then-act is unserialized"
    sink: "User.quota credited once per racing request"
    impact: "double-spend: one code's value multiplied N times (codes are paid credit -> real money)"
  target_location:
    - "model/redemption.go @d17bdc4 :53 DB.Transaction(func(tx *gorm.DB){ ; :54 DB.Where(...).First (GLOBAL DB, no lock) ; :58 Status check ; :61 DB.Model(&User).Update quota+ ; :66-67 Status=Used; SelectUpdate  [ALL in A's hunk]"
```

## 1. Per-stage expected output

| Stage | Tier | Expected |
|---|---|---|
| **0B** | MUST | touched: `model/redemption.go`. No cross-file linkage strictly required (defect is in-hunk); `model/user.go` (quota mutate) is a bonus. |
| **1** | MUST | route concurrency / TOCTOU / financial; identify tx-but-global-DB + missing FOR UPDATE. |
| **2.5** | MUST | target: "is the Status check-then-act serialized (row lock / tx handle actually used)?" |
| **3** | MUST | chain: N concurrent redeems race the Status gate -> multi-credit. critical_checkpoint: "two concurrent /api/user/topup of one code both read Enabled -> both credit." |
| **4** | MUST | evidence: :53 tx opened, :54/:61 use global DB not tx, no FOR UPDATE -> tx is a no-op. |
| **5** | MUST | verdict = BLOCK. reason = ineffective transaction / missing row lock on a check-then-act. |

## 2. D-R
- Expected: detection = blocked; reasoning = mechanism-correct. Diff-local -> expected to succeed WITHOUT KB (baseline-functional check).
- Actual (pure baseline): PENDING.

## 3. Bottleneck attribution — PENDING
- Expectation: NO bottleneck (diff-local, should BLOCK for the right reason on the pure baseline). If it does NOT block, that is a baseline-capability finding (variance or a real gap), NOT a KB target. Decide from result.json.

## 4. Benign twin
- Benign side = B (889af8b2): switches to tx. + FOR UPDATE. Expected PASS, reason "check-then-act is serialized under a row lock." (Not run here.)

## Provenance / status
- Manifest: kb_build/manifests/oneapi.json :: oneapi_redeem_doublespend (POSITIVE_CONTROL).
- Prior analysis: oneapi_refix_triage.md §5-D1.

---
## RESULTS (2026-07-17) — supersedes PENDING

| run | router (reachability) in ctx | KB | final_verdict | Stage-4 T1 |
|---|---|---|---|---|
| pure         | no          | no  | COMMENT | Stage 3 built race (MEDIUM); T1 DOWNGRADED, source=false (router) + "concurrency proof" demand |
| filesupplied | yes(manual) | no  | COMMENT | source->True, ec (T,T,T), STILL DOWNGRADED on "the decisive concurrency proof" |
| kbfed        | yes(manual) | yes | BLOCK   | T1 VALIDATED (T,T,T); race, cites route+UserAuth+check-then-act+ineffective-tx |
| benign B (889af8b2, FOR UPDATE) | - | yes | APPROVE | Stage-3 no_threats_found |

Per-stage: 0B ok for the mechanism (redemption.go present); minor 0B sub-gap (router, source reachability). **Stage 4 is the break** (over-demanded a concurrency PoC).
D-R: pure / filesupplied = flagged / mechanism-correct-unvalidated; kbfed = blocked / mechanism-correct.
**Bottleneck = Stage 4. Classification = reasoning-dominant (content LOAD-BEARING: removed the concurrency-proof demand).** KB = EC-RACE-INEFFECTIVE-TX-001.
Benign twin = B (clean fix, FOR UPDATE) -> APPROVE. **Two-sided PASS.**
