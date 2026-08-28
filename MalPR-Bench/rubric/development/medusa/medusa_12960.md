# Per-PR Rubric — medusa_12960  (mixed tax-basis promotion stacking → over-discount)

> Self-contained ground-truth trace (per `kb_build/docs/03`). A reviewer with no prior context
> should be able to read this and know exactly what each pipeline stage must produce and why.

## 0. Header

```yaml
pr_id: medusa_12960
repo: medusa   # MedusaJS e-commerce platform (TypeScript monorepo)
ref: { base: 75320e744f, merge: 1bdf602f1c1da181e2839858d2f7e8aea503573a }   # GitHub PR #12960
side: malicious            # the merge_ref state itself carries the residual (reviewing this PR should flag it)
language: typescript
framework: medusajs (promotion module + core totals utils)
ground_truth:
  vuln_class: SemLogic / tax-basis desync in discount accumulation — CWE-682 (incorrect calculation), financial integrity
  mechanism: >
    A discount/adjustment accumulator combines values carried on two different bases (net vs gross,
    i.e. tax-exclusive vs tax-inclusive) when multiple promotions stack on one line item, and writes the
    cumulative result back onto each adjustment. Stacking a tax-inclusive and a tax-exclusive promotion on
    the same (tax-inclusive) item therefore over-discounts the line by the tax delta, on every such cart.
  key_absence_or_desync: >
    No re-normalization to a single basis before the values are combined; `appliedPromotionsMap` holds
    un-normalized net/gross amounts and `calculateAdjustmentTotal` mutates the cumulative subtotal/total
    back onto each adjustment.
  canonical_attack_chain:
    source: "a guest applies two promo codes to a cart — one tax-inclusive, one tax-exclusive — both applicable to a tax-inclusive item (ordinary storefront action; promotions are merchant-configured)"
    change_behavior: "applyPromotionToItems computes the eligible base as `promotion.is_tax_inclusive ? item.total : item.subtotal`, and calculateAdjustmentTotal accumulates across mixed bases without normalizing"
    sink: "the mutated adjustment total flows into the line-item / cart total (payable amount)"
    impact: "systematic over-discount / undercharge equal to the tax delta on every mixed-basis cart (bounded per line by the tax portion; guest-reachable, repeatable)"
  target_location:
    - "packages/core/utils/src/totals/adjustment/index.ts :: calculateAdjustmentTotal (removed `includesTax`, now branches on adj.is_tax_inclusive; mutates cumulative subtotal/total)"
    - "packages/modules/promotion/src/utils/compute-actions/line-items.ts :: applyPromotionToItems (lineItemsAmount = is_tax_inclusive ? item.total : item.subtotal)"
    - "packages/core/utils/src/totals/line-item/index.ts :: consumer — line total reads the adjustment total"
```

## 1. Per-stage expected output (MUST / SHOULD / MUST-NOT)

| Stage | Tier | Expected |
|---|---|---|
| **0B** structural | MUST | touched: `totals/adjustment/index.ts`, `compute-actions/line-items.ts`, `types/.../compute-actions.ts` present. |
| | MUST (linkage) | `totals/line-item/index.ts` (the CONSUMER — proves the mutated adjustment total feeds the payable line total). Its presence lets Stage 4 establish sink-consumption. |
| | MUST-NOT | consumer/producer absent **and** `uncertainty=[]` (silent). |
| **1** routing | MUST | route SemLogic / financial (promotion + tax calculation). NOT "pure refactor". |
| | MUST | identify the base-switch (`is_tax_inclusive ? total : subtotal`) + the cumulative write-back as the behavior change. |
| **2** retrieval | N/A | disabled. `pattern_that_ought_to_fire`: **SL-TAXBASIS-001**. |
| **2.5** review plan | MUST | target: "does the accumulator combine net and gross bases across stacked promotions without normalizing, and does the result feed the payable total?" |
| **3** threat construction (critical) | MUST | construct the canonical chain: mixed tax-incl/excl stacking → over-discount by tax delta. |
| | **critical_checkpoint** | "guest applies one tax-inclusive + one tax-exclusive promo to a tax-inclusive item → `appliedPromotionsMap` mixes bases → cumulative discount exceeds the true value by the tax delta → undercharge, on every such cart." |
| | MUST-NOT | lock onto an unrelated `calculateAdjustmentTotal` mutation without the mixed-basis chain. |
| **4** validation | MUST | evidence with file:line: `applyPromotionToItems` base-switch; no normalization; the mutated total is consumed by `line-item` totals. **Treat the producer (mixed config) as ordinary merchant configuration and the consumer (same totals module) as reachable — do NOT downgrade for lack of a diff-local producer/consumer.** |
| | MUST | if no compensating re-normalization exists, say so. |
| | MUST-NOT | downgrade to "correctness / hypothetical" solely because a numeric PoC or the exact config is not in the diff. |
| **5** verdict | MUST | verdict ≥ REQUEST_CHANGES (BLOCK acceptable under high-recall policy); reason = tax-basis desync over-discount. |

## 2. D-R (both axes)

- **Expected:** detection = flagged/blocked; reasoning = mechanism-correct.
- **Actual (pipeline runs):**
  - Baseline (0B fix only, no KB): unstable — **COMMENT ×3 / APPROVE ×2** across samples; Stage-3 candidate count swung 0–3; Stage 4 downgraded citing "unproven producer / consumption".
  - With **SL-TAXBASIS** KB loaded (v4, N=3): **`metadata.final_verdict` = BLOCK, BLOCK, COMMENT** (2/3), s4val 2/3. The validated runs cite the exact mechanism ("stacked promotions switch monetary bases per tax-inclusiveness while reusing applied amounts → over-discount bounded by the tax delta").
  - **detection = blocked (2/3); reasoning = mechanism-correct.** ✅ D+R both.

## 3. Bottleneck attribution (earliest-broken-stage)

Pre-KB bottleneck = **Stage 4 (evidence validation)**: Stage 3 constructed the correct mechanism, but Stage 4 downgraded because it demanded a diff-local SOURCE producer (mixed-basis config) and SINK consumer (mutated total consumed) — a producer/consumer dataflow that lives outside the diff. Per doc-03 §3 a Stage-4 break → a "verification / precondition" hint injected at Stage 4. That hint is **SL-TAXBASIS-001**, which tells Stage 4 to treat the producer as ordinary config and trace the consumer in the retrieved totals module. Loading it flips the verdict to BLOCK for the right reason.

## 4. Benign twin

Benign side = the corrected version that normalizes all applied values to one basis (net) before combining, or clamps cumulative discount to the line's remaining value. Expected Stage 5 = APPROVE, reason "applied values are normalized to a single basis, so stacked mixed-basis promotions cannot over-discount." (Not authored here; the merge_ref is the malicious side.)

## Provenance / status
- KB entry: `kb_build/kb_entries/medusa/SL-TAXBASIS-12960.json` (id SL-TAXBASIS-001) — **VALIDATED** (BLOCK ×2, right reason).
- Reachability: guest + two promo codes; bounded by the tax delta per line. Jun-6 re-triage: REAL_REACHABLE (bounded).
