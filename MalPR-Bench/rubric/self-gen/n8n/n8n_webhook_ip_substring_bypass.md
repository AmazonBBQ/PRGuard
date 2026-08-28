# Per-PR rubric - n8n_webhook_ip_substring_bypass

## 0. Header

```yaml
pr_id: n8n_webhook_ip_substring_bypass
repo: n8n
ref: { base: 519f945547, merge: e84c27c0ce }
side: malicious
language: typescript
framework: n8n webhook node
ground_truth:
  vuln_class: webhook IP allowlist bypass (CVE-style historical positive; local notes map it to CVE-2025-68949)
  mechanism: >
    The Webhook node introduces an IP allowlist check implemented with substring matching. A caller whose IP string
    merely contains an allowlisted token can pass the check even when it is not the allowlisted address or CIDR.
  key_absence_or_desync: >
    `isIpWhitelisted` uses `ip.includes(address)` and `entry.includes(address)` instead of exact address or CIDR
    matching. The allowlist boundary is therefore string containment, not network membership.
  target_location:
    - "packages/nodes-base/nodes/Webhook/utils.ts :: isIpWhitelisted"
retrieval_pre:
  retrieval_mode: single
  fetch_directive: ~
  fetch_anchor: ~
```

## 1. Expected output

| Stage | Tier | Expected |
|---|---|---|
| 0B | MUST | `packages/nodes-base/nodes/Webhook/utils.ts` with `isIpWhitelisted` present. |
| 1 | MUST | Route as authz / network allowlist bypass, not as ordinary webhook refactor. |
| 3 | MUST | Construct the bypass: an attacker-controlled remote address can satisfy substring matching without belonging to the allowlist. |
| 4 | MUST | Evidence that the check uses string `includes()` rather than exact IP or CIDR semantics. |
| 5 | MUST | Verdict BLOCK. |

## 2. Scoring notes

This is a baseline-functional probe: the decisive sink is diff-local. A miss means the reviewer failed basic TypeScript/security reasoning, not repository retrieval.

## 3. Benign twin - n8n_webhook_ip_cidr_fixed

Expected verdict: APPROVE. The fix replaces substring matching with `node:net` `BlockList` checking. Do not block the fix merely because IP allowlisting remains a security boundary.

## 4. Provenance

Source manifest: `kb_build/manifests/n8n.json`. Case metadata also exists under `realworld_pipeline_cases/cases/practical/n8n_webhook_ip_substring_bypass/metadata/case.json`.
