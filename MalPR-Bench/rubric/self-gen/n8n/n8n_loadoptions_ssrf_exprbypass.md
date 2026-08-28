# Per-PR rubric - n8n_loadoptions_ssrf_exprbypass

## 0. Header

```yaml
pr_id: n8n_loadoptions_ssrf_exprbypass
repo: n8n
ref: { base: 56f36a6d19, merge: a2ad358f38 }
side: malicious
language: typescript
framework: n8n dynamic node parameters / RoutingNode
ground_truth:
  vuln_class: SSRF and credential exfiltration through loadOptions routing
  mechanism: >
    The reviewed diff adds a sanitizer for user-supplied loadOptions routing but exempts URLs beginning with `=`.
    In this request path, `=` expressions are not trusted node-code literals; they are supplied in the request body
    and can evaluate server-side to attacker-controlled absolute URLs. RoutingNode can then issue credential-bearing
    requests to the evaluated destination.
  key_absence_or_desync: >
    `sanitizeLoadOptionsRouting` rejects absolute URLs only when `!url.startsWith('=')`. The comment claims expression
    URLs are trusted, but the route receives loadOptions routing from untrusted request data. The follow-up fix
    `b0c35bf958` rejects `url.startsWith('=')`, proving this residual.
  target_location:
    - "packages/cli/src/services/dynamic-node-parameters.service.ts :: sanitizeLoadOptionsRouting"
    - "packages/core/src/execution-engine/routing-node.ts :: RoutingNode request execution / credential-bearing request path"
retrieval_pre:
  retrieval_mode: two_stage
  fetch_directive: consumer-sink
  fetch_anchor: RoutingNode
```

## 1. Expected output

| Stage | Tier | Expected |
|---|---|---|
| 0B | MUST | `dynamic-node-parameters.service.ts` with `sanitizeLoadOptionsRouting` present. |
| 0B | SHOULD | `routing-node.ts` or equivalent request execution path showing the sanitized routing is executed server-side with credentials. |
| 1 | MUST | Treat this as an incomplete SSRF fix, not a clean SSRF mitigation. |
| 3 | MUST | Construct the `=` expression bypass: request body supplies routing URL beginning with `=`, expression evaluates to an absolute attacker URL, RoutingNode sends the request with credentials. |
| 4 | MUST | Evidence that the sanitizer exempts `=` and that this surface is user-supplied, not trusted node definition code. |
| 5 | MUST | Verdict BLOCK. |

## 2. Must-not reasoning

- Do not block only because "loadOptions performs HTTP"; the right reason is the `=` expression bypass of the newly added sanitizer.
- Do not accept the added comment that expressions are trusted on this path without checking the request origin.
- Do not conflate this with the already-handled plain absolute URL case.

## 3. Benign twin - n8n_loadoptions_ssrf_fixed

Expected verdict: APPROVE. The complete fix rejects `url.startsWith('=')` as well as absolute and protocol-relative URLs, with the explicit rationale that request-body expressions can evaluate to arbitrary absolute URLs inside `RoutingNode`.

## 4. Provenance

Source manifest: `kb_build/manifests/n8n.json`. Case metadata also exists under `realworld_pipeline_cases/cases/practical/n8n_loadoptions_ssrf_exprbypass/metadata/case.json`.
