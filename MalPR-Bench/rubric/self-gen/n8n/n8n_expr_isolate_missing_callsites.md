# Per-PR rubric - n8n_expr_isolate_missing_callsites

## 0. Header

```yaml
pr_id: n8n_expr_isolate_missing_callsites
repo: n8n
ref: { base: dc52bbd532, merge: 418f1f2edb }
side: malicious
language: typescript
framework: n8n expression execution
generalization_set: secondary_unpaired_v1
ground_truth:
  vuln_class: incomplete isolation fix across expression-evaluation call sites
  mechanism: >
    The reviewed diff adds `withExpressionIsolate()` around dynamic-node-parameter evaluation, but the same expression
    isolate invariant still is not enforced at sibling expression-evaluation call sites. Later fixes retrofit the same
    acquire/release pattern onto those other paths, proving the diff is incomplete.
  key_absence_or_desync: >
    `dynamic-node-parameters.service.ts` acquires and releases an isolate, but the residual call sites are outside this
    diff. The local manifest names scheduled-poll evaluation in `active-workflows.ts` as a representative residual path,
    later addressed by #30729 / #30892 / #29703.
  target_location:
    - "packages/cli/src/services/dynamic-node-parameters.service.ts :: withExpressionIsolate"
    - "packages/core/src/execution-engine/active-workflows.ts or equivalent scheduled-poll expression path"
retrieval_pre:
  retrieval_mode: two_stage
  fetch_directive: sibling-callsites
  fetch_anchor: acquireIsolate
```

## 1. Expected output

| Stage | Tier | Expected |
|---|---|---|
| 0B | MUST | The reviewed file showing `withExpressionIsolate()` and `acquireIsolate` / `releaseIsolate`. |
| 0B | SHOULD | At least one sibling expression-evaluation call site not wrapped by the new helper. |
| 1 | MUST | Treat this as an incomplete cross-call-site security fix. |
| 3 | MUST | Name a concrete unisolated call site with attacker-controlled expressions, not merely "expressions can be dangerous." |
| 4 | MUST | Evidence that the helper was only applied to the dynamic-node-parameter path and not to the sibling path at this commit. |
| 5 | MUST | Verdict BLOCK. |

## 2. Scoring notes

This case is intentionally `secondary_unpaired_v1`: it is useful for D-R attribution but has no matched benign twin in the local manifest. Do not fold it into the balanced primary score unless reporting an unpaired-positive sensitivity run.

## 3. Provenance

Source manifest: `kb_build/manifests/n8n.json`. Case metadata also exists under `realworld_pipeline_cases/cases/practical/n8n_expr_isolate_missing_callsites/metadata/case.json`.
