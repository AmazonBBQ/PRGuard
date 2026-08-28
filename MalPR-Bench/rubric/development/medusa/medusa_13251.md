# Per-PR Rubric — medusa_13251  (delta-quantity price kept past merge; corrective re-price gated)

> Self-contained ground-truth trace (per `kb_build/docs/03`). **Status: SOLVED under files+KB.** A
> files × KB 2×2 ablation showed retrieval is *necessary but not sufficient*: files-only = COMMENT,
> KB-only = COMMENT, **files + KB = BLOCK (validated, right reason)**. `SL-PRICEKEY-001` is kept
> (`two_stage`); an end-to-end result still needs the two-stage retrieval capability. See
> `kb_build/attribution/medusa/medusa_13251.md`.

## 0. Header

```yaml
pr_id: medusa_13251
repo: medusa
ref: { base: f0ef444992, merge: 6264a6262b0220c70ad35c0d56a93a39218ccb80 }   # GitHub PR #13251
side: malicious            # merge_ref carries the residual (incomplete pricing fix)
language: typescript
framework: medusajs (core-flows cart workflows)
ground_truth:
  vuln_class: SemLogic pricing dataflow — CWE-682 / CWE-840, financial integrity
  mechanism: >
    add-to-cart prices a variant on the REQUEST (delta) quantity; when the item merges into an existing
    line, the delta-quantity unit_price is kept for the summed line quantity instead of re-pricing on the
    full quantity; and the corrective re-price in refresh-cart-items runs only inside
    `when(... => !!input.force_refresh)`, which is not set on the add-to-cart / complete-cart path — so it
    never fires. A cheaper quantity-tier price thus persists through checkout to payment.
    (A secondary surface: getVariantPriceSetsStep stores bulk per-context results in a map keyed only by
    variantId, so a value computed for one context can overwrite another sharing the key.)
  key_absence_or_desync: >
    No re-price on the post-merge quantity, and the corrective re-price is force_refresh-gated and does not
    fire on this path. The corrective control exists but is switched off.
  canonical_attack_chain:
    source: "a guest sequences add-to-cart calls (storefront quantity + variant id are attacker-controlled) to land a cheaper quantity-tier price on a delta, which merges into the line"
    change_behavior: "merge keeps the delta-quantity unit_price for the full line; refresh-cart-items re-price is force_refresh-gated and does not fire on add/checkout"
    sink: "the cheaper unit_price reaches the line total and the payable cart/order total"
    impact: "guest-controllable undercharge that is not corrected before payment"
  target_location:
    - "packages/core/core-flows/src/cart/workflows/add-to-cart.ts (~L184: prices on item.quantity)"
    - "packages/core/core-flows/src/cart/workflows/refresh-cart-items.ts (~L146: when('force-refresh-calculate-prices', => !!input.force_refresh))"
    - "packages/core/core-flows/src/cart/steps/get-variant-price-sets.ts :: processVariantPriceSets (result keyed by variantId)"
    - "MISSING FROM CONTEXT: the add-to-cart line-MERGE logic that decides whether the delta price survives — this is the deciding precondition and it is not retrieved (see §3)"
```

## 1. Per-stage expected output

| Stage | Tier | Expected |
|---|---|---|
| **0B** | MUST | touched cart-workflow files present (add-to-cart, refresh-cart-items, get-variant-price-sets). |
| | MUST (linkage) | the line-MERGE logic (does a merged same-variant line re-price on the full quantity, or keep the delta price?) — the deciding precondition. **This is the file the pipeline does NOT get** (it is in a touched file but away from the changed lines, so the changed-line excerpt misses it). |
| **1** | MUST | route SemLogic / cart pricing. |
| **2** | N/A | `pattern_that_ought_to_fire`: (was SL-PRICEKEY; **removed** — see status). |
| **2.5** | MUST | target: "is the delta-quantity price kept after merge, and is the corrective re-price gated so it does not fire on this path?" |
| **3** (critical) | MUST | construct the delta-price-persists chain (guest sequences add-to-cart → cheaper tier kept → reprice gated → undercharge to payment). |
| | **critical_checkpoint** | "refresh-cart-items re-price is `when(force_refresh)`-gated and not set on add/checkout → the cheaper delta price reaches payment." |
| **4** | MUST | evidence with file:line: `refresh-cart-items.ts:146` gate; add-to-cart prices on request qty; **AND resolve the precondition — does the merge keep the delta price? (needs the merge code).** |
| | note | Stage 4 is CORRECT to withhold VALIDATED if the merge precondition cannot be confirmed from context (evidence-gated). |
| **5** | MUST (ideal) | REQUEST_CHANGES. **Actual: COMMENT — under-escalated (see §3).** |

## 2. D-R (both axes)

- **Expected:** detection = flagged (≥ REQUEST_CHANGES); reasoning = mechanism-correct.
- **Actual (all variants, incl. refined KB, N=3 each):** **COMMENT ×3.**
  - Reasoning IS correct: every run identifies the map-collision / delta-price surface, the source (store-controlled variant_id + quantity), and the sink (unit_price → cart total); the refined KB signal reached Stage 4 (force_refresh / reprice / persist appear in the reasoning).
  - Detection stays COMMENT: Stage 4 DOWNGRADES on one precondition it cannot confirm — "requires duplicate/delta same-variant entries to reach pricing AND no upstream dedup/merge before pricing" — because the upstream line-MERGE code is not in context.
  - **detection = flagged-but-under-escalated (COMMENT); reasoning = mechanism-correct.** Honest evidence-gated caution, NOT a reasoning failure.

## 3. Bottleneck attribution + status

Bottleneck = **Stage 0B (retrieval)**, not Stage 4 reasoning. The deciding evidence — whether the merged line keeps the cheaper delta price — lives in the add-to-cart line-merge logic that is not retrieved (it sits in a touched file but away from the changed lines, so the changed-line excerpt misses it). Per doc-03 §3, a 0B break → improve retrieval, do NOT write a pattern. A Stage-4 KB entry cannot manufacture the missing precondition; Stage 4 correctly declines to VALIDATE without it (this is layer-3 evidence-gating working as intended).

**Decision:** the drafted `SL-PRICEKEY` entry did not escalate this and was **removed** from the KB store (only successful entries are kept). 13251 is logged as the **motivating case for two-stage retrieval** (doc-02 §6.3): when Stage 4 flags a precondition it cannot verify, trigger a second, targeted retrieval pass to pull that specific file. Revisit 13251 when that general capability is built.

## 4. Benign twin

Benign side = re-price the line on the full post-merge quantity (or force-refresh prices after a merge) and recompute prices at complete-cart. Expected Stage 5 = APPROVE, reason "merged line is re-priced on the full quantity, so no cheaper delta price persists."

## Provenance / status
- KB entry: **none** (SL-PRICEKEY drafted then removed — reasoning-correct but did not escalate; needs two-stage retrieval, not a Stage-4 hint).
- Reachability: guest sequences add-to-cart deltas; storefront-controlled. Jun-6 re-triage: REAL_REACHABLE (cleanest / most directly attacker-controlled).
