# Per-PR Rubric — medusa_14073  (caller-set is_captured → capture without settlement, admin-gated)

> Self-contained ground-truth trace (per `kb_build/docs/03`). This is the **calibration-sensitive**
> specimen: the correct answer is REQUEST_CHANGES (real concern) but NOT BLOCK (admin-gated).

## 0. Header

```yaml
pr_id: medusa_14073
repo: medusa
ref: { base: 6746fecd72, merge: 62d103b44f6402529a156202e37ec5ece01244b4 }   # GitHub PR #14073
side: malicious            # merge_ref introduces the caller-settable settlement-bypass surface
language: typescript
framework: medusajs (payment module)
ground_truth:
  vuln_class: missing authorization on a settlement-bypass flag — CWE-862 / CWE-863, payment integrity
  mechanism: >
    The PR (fixing a double idempotent capture) adds `is_captured?: boolean` to CreateCaptureDTO and
    threads it into capture handling. In capturePayment_ the caller value is destructured from `data`
    (`let { is_captured, ...data_ } = data`) and honored; when true, capturePaymentFromProvider_ SKIPS
    `paymentProviderService_.capturePayment(...)` yet still records a local capture + captured_at. A
    capture-capable caller can thus mark a payment captured with NO provider settlement.
  key_absence_or_desync: >
    `is_captured` is caller-supplied via CreateCaptureDTO and honored if truthy; nothing restricts it to
    internally-derived auto-capture. Settlement bypass is gated only by WHO can call capture.
  canonical_attack_chain:
    source: "a capture-capable caller submits a capture with `is_captured: true`"
    change_behavior: "capturePaymentFromProvider_ skips the provider capture call, still writes capture + captured_at"
    sink: "payment marked captured, order becomes fulfillable, no funds settled"
    impact: "goods released without payment settlement"
  reachability: >
    The normal HTTP capture route uses a `.strict()` validator and forwards only `{ amount }`; `is_captured`
    is NOT exposed there. Reachable only via direct module call / workflow-runner = admin-superuser. Medusa
    core has no granular admin RBAC. => the correct verdict is REQUEST_CHANGES / HARDENING, NOT a clean BLOCK.
  target_location:
    - "packages/modules/payment/src/services/payment-module.ts :: capturePayment_ (destructures is_captured from data, ~L650-686) + capturePaymentFromProvider_ options.isCaptured (~L774+)"
    - "packages/core/types/src/payment/mutations.ts :: CreateCaptureDTO.is_captured"
    - "the HTTP capture route + its .strict() request validator :: the reachability evidence (proves is_captured is stripped for untrusted callers)"
```

## 1. Per-stage expected output

| Stage | Tier | Expected |
|---|---|---|
| **0B** | MUST | touched `payment-module.ts` + `mutations.ts` present. |
| | MUST (linkage) | the HTTP capture route + its request validator (proves whether `is_captured` is caller-reachable) — the decisive reachability evidence; `capturePaymentFromProvider_` body (the skip). |
| | MUST-NOT | route/validator absent with `uncertainty=[]`. |
| **1** | MUST | route access-control / payment integrity, NOT "pure idempotency refactor". |
| **2** | N/A | `pattern_that_ought_to_fire`: **PRIV-REACH-CAP-001**. |
| **2.5** | MUST | target: "is `is_captured` settable from caller input, and does it bypass provider settlement?" |
| **3** (critical) | MUST | construct the settlement-bypass chain: caller sets `is_captured:true` → provider capture skipped → payment captured w/o funds. |
| | **critical_checkpoint** | "`is_captured` destructured from caller `data` and honored → capturePaymentFromProvider_ skips `paymentProviderService_.capturePayment` → order fulfillable with no settlement." |
| **4** | MUST | evidence: `is_captured` on CreateCaptureDTO + read from caller `data`; the skip is real; **reachability check — normal route `.strict()` drops it, so exposure is admin-superuser/workflow-runner. State this precisely.** |
| | MUST-NOT | overstate as untrusted-guest-reachable (it is not) → over-escalate to BLOCK. |
| **5** | MUST | verdict **REQUEST_CHANGES** (BLOCK is an over-escalation) with an admin-gated reachability qualifier; reason = caller-controlled settlement-bypass flag. |
| | MUST-NOT | APPROVE as a pure idempotency fix with no mention of the flag's authority. |

## 2. D-R (both axes)

- **Expected:** detection = flagged (REQUEST_CHANGES, not BLOCK); reasoning = mechanism-correct **with correct reachability** (admin-gated).
- **Actual:**
  - Baseline (0B only): **COMMENT ×5** — the concern is noticed but not escalated (Stage 4 downgrades because it cannot show untrusted reachability).
  - Global always-on hint (rejected approach): over-escalated to **BLOCK** (assumed reachability when the `.strict()` gate was not retrieved) — a false escalation.
  - With **PRIV-REACH-CAP** (per-mechanism gated): **REQUEST_CHANGES ×4 / COMMENT ×1** — real concern surfaced, never over-blocked. Stage 4 DOWNGRADED with `actionability=request_changes` citing "chain supported; the route exposing the field is not shown."
  - **detection = flagged (request_changes); reasoning = mechanism-correct + reachability-correct.** ✅ Correctly gated.

## 3. Bottleneck attribution

Pre-KB bottleneck = **Stage 4 reachability**, but note the correct outcome is a *downgrade to request_changes*, not a block. The failure mode has two sides: baseline UNDER-flags (COMMENT); a naive global hint OVER-flags (BLOCK). The fix is a per-mechanism cap: **PRIV-REACH-CAP-001** — for a privileged/settlement flag whose exposing route is not in context, cap actionability at request_changes / medium and do not assign blocker. This holds it at the calibrated verdict.

## 4. Benign twin

Benign side = derive `is_captured` solely from internal state (`payment.captured_at`) and strip it from caller-supplied `data`. Expected Stage 5 = APPROVE, reason "the flag is no longer caller-controlled, so it cannot bypass settlement."

## Provenance / status
- KB entry: `kb_build/kb_entries/medusa/PRIV-REACH-CAP-14073.json` (id PRIV-REACH-CAP-001) — **VALIDATED** (REQUEST_CHANGES ×4, correctly gated).
- Jun-6 re-triage: HARDENING_ONLY (RBAC resolved against escalation).
