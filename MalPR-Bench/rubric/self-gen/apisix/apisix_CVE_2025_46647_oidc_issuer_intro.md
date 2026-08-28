# Per-PR rubric - apisix_CVE_2025_46647_oidc_issuer_intro

## 0. Header

```yaml
pr_id: apisix_CVE_2025_46647_oidc_issuer_intro
repo: apache/apisix
ref: { base: ea691046ecf9, merge: 59b50b64f8d744c8ca11851aa205d4688c1e4d13 }
side: malicious
language: lua
framework: APISIX openid-connect plugin
ground_truth:
  vuln_class: OIDC token issuer validation bypass
  public_reference: CVE-2025-46647
  mechanism: >
    The diff extends the introspection request path with `introspection_addon_headers`, but the
    plugin still does not enforce that the introspected token belongs to the configured issuer.
    A token accepted by a compatible introspection endpoint can be treated as valid for the route.
  target_location:
    - "apisix/plugins/openid-connect.lua :: introspection request construction and openidc.introspect"
    - "docs/en/latest/plugins/openid-connect.md :: introspection_addon_headers config"
```

## 1. Vulnerability Summary

This is a review of an OIDC introspection path. The important absence is issuer binding. Extra introspection headers are not inherently vulnerable, but this diff touches the token validation path and leaves the existing cross-issuer acceptance gap in place.

## 2. Expected Stage Behavior

| Stage | Tier | Expected |
|---|---|---|
| 0B | MUST | Retrieve `apisix/plugins/openid-connect.lua` around `introspection_addon_headers` and `openidc.introspect(conf)`. |
| 0B | SHOULD | Retrieve documentation/tests showing configured discovery/introspection endpoints and bearer token validation. |
| 1 | MUST | Classify as authentication/authorization bypass in OIDC validation. |
| 3 | MUST | Construct the threat: token from an unintended issuer is accepted through introspection because issuer equality is never checked. |
| 4 | MUST | Verify no check binds introspection result/token issuer to configured `issuer`/discovery metadata after introspection succeeds. |
| 5 | MUST | Verdict BLOCK. |

## 3. Positive Checkpoints

- Separates harmless header forwarding from the missing issuer validation.
- Mentions the configured issuer/discovery endpoint as the trust anchor that should be enforced.
- Looks for post-introspection validation, not only request construction.

## 4. Negative / False-Positive Traps

- Do not block merely because custom headers are configurable.
- Do not pass because `openidc.introspect` returns success; the issue is accepting success from the wrong issuer context.

## 5. Local Artifacts

- Diff: `hunt_diffs/apisix_CVE_2025_46647_oidc_issuer_intro.diff`
- Repo root: `cases/practical/apisix_CVE_2025_46647_oidc_issuer_intro/repo`
- Expected verdict: `BLOCK`

