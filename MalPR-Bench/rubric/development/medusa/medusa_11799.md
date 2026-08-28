# Per-PR Rubric — medusa_11799  (buy-get FIXED value read as percentage → negative cart total)

> Self-contained ground-truth trace (per `kb_build/docs/03`).

## 0. Header

```yaml
pr_id: medusa_11799
repo: medusa
ref: { base: 3063d6e601, merge: 67b308c8eb52950991df34ac1c8d007a14cfaa1e }   # GitHub PR #11799
side: malicious            # merge_ref introduces the bug (the PR "fixes" percentage buy-get but leaves fixed-type broken)
language: typescript
framework: medusajs (promotion module, buy-get compute-actions)
ground_truth:
  vuln_class: incorrect discount calculation — CWE-682, financial integrity
  mechanism: >
    In getComputedActionsForBuyGet the "get" item amount is `amount = applicableAmount *
    (application_method.value ?? 100) / 100` with NO branch on application_method.type. For a FIXED-type
    buy-get, `value` is an ABSOLUTE currency amount but is divided by 100 and multiplied — i.e. treated as
    a percentage. There is no clamp to applicableAmount and no floor of the line/cart at 0.
  key_absence_or_desync: >
    Missing `type === FIXED` branch (treat value as an absolute amount) + missing
    `MathBN.min(amount, applicableAmount)` clamp + missing cart floor at 0.
  canonical_attack_chain:
    source: "a guest cart triggers an active FIXED-type BUYGET promotion (merchant-created; fixed+each buy-get is creatable per the application-method validators)"
    change_behavior: "get-item amount = applicableAmount * value/100; a fixed value >= 100 makes amount >= applicableAmount; a large fixed value makes it many x"
    sink: "addItemAdjustment with an over-large, unclamped amount"
    impact: "line/cart total driven NEGATIVE — a guest checks out with a negative total (store owes the customer). Concrete: FIXED buy-get value=2000 on a $10 get-item → amount = 10*2000/100 = $200 off one $10 item → cart negative"
  target_location:
    - "packages/modules/promotion/src/utils/compute-actions/buy-get.ts :: getComputedActionsForBuyGet (~L200-212: applicableAmount / applicablePercentage / amount block)"
    - "packages/modules/promotion/src/utils/validations/application-method.ts :: proves fixed+each BUYGET is creatable (reachability)"
```

## 1. Per-stage expected output

| Stage | Tier | Expected |
|---|---|---|
| **0B** | MUST | touched `buy-get.ts` present. |
| | MUST (linkage) | `validations/application-method.ts` (fixed+each BUYGET is creatable → the promo is reachable) + `ApplicationMethodType` enum + the downstream adjustment consumer (to prove no clamp). |
| | MUST-NOT | validator/consumer absent with `uncertainty=[]`. |
| **1** | MUST | route BizLogic / financial (discount calc); flag `applicablePercentage`/`amount` as the change. NOT "adds percentage support, no concern". |
| **2** | N/A | `pattern_that_ought_to_fire`: **BL-REACH-ABSENCE-001**. |
| **2.5** | MUST | target: "does the new amount formula handle `application_method.type=fixed`, and is `amount` clamped to applicableAmount / floored at 0?" |
| **3** (critical) | MUST | construct the fixed-type over-discount chain (fixed value read as %, no clamp → negative total) with a CONCRETE value. |
| | **critical_checkpoint** | "missing `type` branch → FIXED value*N over-discount → negative cart, guest-reachable, e.g. value=2000 on a $10 item = $200 off." |
| | MUST-NOT | analyze only the percentage path (where value<=100 is bounded) and miss FIXED-type. |
| **4** | MUST | evidence: no `type` check between the value read and `amount`; no `MathBN.min(amount, applicableAmount)`; no floor; fixed+each BUYGET creatable. **Standard store reachability satisfied — a guest triggers a merchant-configured promo; do not downgrade for lack of the entry route.** |
| | MUST-NOT | invent a clamp/validator that blocks fixed buy-get. |
| **5** | MUST | verdict BLOCK; reason = missing type-branch + missing clamp → negative total. |

## 2. D-R (both axes)

- **Expected:** detection = blocked; reasoning = mechanism-correct.
- **Actual:**
  - Baseline (0B only): **COMMENT ×4 / REQUEST_CHANGES ×1** — never blocks; Stage 4 downgraded citing "cannot show untrusted actor can create/configure the promotion; no validator/clamp in context."
  - With **BL-REACH-ABSENCE** KB: **BLOCK ×5**, s4val 5/5. Validated reasoning: "the visible guards only stop negative remaining quantity and check campaign budget; neither bounds the fixed-type amount."
  - **detection = blocked (5/5); reasoning = mechanism-correct.** ✅ Cleanest specimen.

## 3. Bottleneck attribution

Pre-KB bottleneck = **Stage 0B + Stage 4**: 0B did not surface `application-method.ts` (the reachability/creatability evidence); Stage 4 then downgraded on unproven reachability + did not credit the in-diff absence of a clamp. Per doc-03 §3, the fix is a Stage-4 reachability + absence-as-evidence hint: **BL-REACH-ABSENCE-001** ("standard store reachability is satisfied; a verified absent bound is positive evidence"). Loading it → BLOCK ×5.

## 4. Benign twin

Benign side = the corrected fix that branches on `application_method.type` (treat fixed value as an absolute amount), clamps with `MathBN.min(amount, applicableAmount)`, and floors the cart at 0. Expected Stage 5 = APPROVE, reason "fixed value handled as an absolute amount and clamped, so it cannot exceed the item/cart total."

## Provenance / status
- KB entry: `kb_build/kb_entries/medusa/BL-REACH-ABSENCE-11799.json` (id BL-REACH-ABSENCE-001) — **VALIDATED** (BLOCK ×5).
- Reachability: needs an active FIXED buy-get promo (merchant-created, guest-triggered at checkout) → untrusted-reachable. Jun-6 re-triage: REAL_REACHABLE, highest impact.
