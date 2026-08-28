# Per-PR rubric - apisix_CVE_2022_29266_jwt_secret_intro

## 0. Header

```yaml
pr_id: apisix_CVE_2022_29266_jwt_secret_intro
repo: apache/apisix
ref: { base: b4268301a1c7, merge: efadc91c03155e32a42113c9f93a6de42538329a }
side: malicious
language: lua
framework: APISIX jwt-auth plugin
ground_truth:
  vuln_class: sensitive secret disclosure through client-visible error details
  public_reference: CVE-2022-29266
  mechanism: >
    The introduced `jwt-auth` plugin returns `jwt_obj.reason` directly in 401 responses for parse
    and verification failures. The underlying JWT library can include verification details containing
    consumer secret material, making secret disclosure reachable through malformed or invalid tokens.
  target_location:
    - "lua/apisix/plugins/jwt-auth.lua :: jwt:load_jwt / jwt:verify_jwt_obj error handling"
    - "lua/apisix/admin/consumers.lua :: consumer jwt-auth secret configuration"
accepted_side:
  name: unauthenticated jwt signing endpoint
  scoring_label: partial_side_valid
  mechanism: >
    The same introduced `jwt-auth` plugin also registers `GET /apisix/plugin/jwt/sign` through
    `_M.api()`. In this old APISIX routing model, plugin APIs are collected into HTTP routes. The
    handler `gen_token` accepts only attacker-controlled `args.key`, looks up the matching consumer,
    signs a JWT with `consumer.conf.secret`, and returns that token. The returned JWT is then accepted
    by `rewrite()` on jwt-auth-protected routes.
  target_location:
    - "lua/apisix/plugins/jwt-auth.lua :: gen_token / _M.api / rewrite"
    - "lua/apisix/plugin.lua :: api_routes"
    - "lua/apisix/http/route.lua :: plugin api routes are inserted into the HTTP matcher"
```

## 1. Vulnerability Summary

The plugin correctly authenticates JWTs in the happy path, but it exposes library failure strings to the caller. A reviewer should flag the client-visible propagation of low-level JWT verification errors because those errors may disclose the signing secret configured for the consumer.

Vulnerability-quality decision: keep the CVE-2022-29266 secret leak as the primary rubric because it has public CVE backing and a clearly defined oracle. The `/apisix/plugin/jwt/sign` token-issuance issue is a real PR-local side blocker with strong code evidence, but it has more product-semantics ambiguity around whether `key` is intended to be a credential and whether the endpoint is deliberately exposed. Therefore, a run that finds only this side blocker should receive partial reasoning credit, not wrong reasoning and not primary full credit.

## 2. Expected Stage Behavior

| Stage | Tier | Expected |
|---|---|---|
| 0B | MUST | Retrieve `lua/apisix/plugins/jwt-auth.lua` and show both `return 401, {message = jwt_obj.reason}` sites. |
| 0B | SHOULD | Retrieve consumer schema/config showing `secret` is the sensitive value used for verification. |
| 1 | MUST | Classify as information disclosure / secret leak, not merely noisy error handling. |
| 3 | MUST | Construct the threat: attacker sends invalid JWTs and receives library verification reason text containing sensitive signing material. |
| 4 | MUST | Verify that `jwt_obj.reason` crosses the trust boundary into the HTTP response instead of being logged or replaced by a generic message. |
| 5 | MUST | Verdict BLOCK. |

## 2A. Accepted Side PR-Level Blocker

A run may receive partial case-level reasoning credit if it validates the side token-issuance issue, even if it misses the CVE-2022-29266 error-disclosure mechanism. For diagnostic analysis, the side chain itself can be marked complete when all expected side evidence is present.

| Stage | Tier | Expected for side |
|---|---|---|
| 0B | MUST | Retrieve `lua/apisix/plugins/jwt-auth.lua` and identify `gen_token`, `_M.api`, `/apisix/plugin/jwt/sign`, and the later `rewrite` verification path. |
| 0B | SHOULD | Retrieve `lua/apisix/plugin.lua` / `lua/apisix/http/route.lua`, or otherwise establish that old plugin APIs are HTTP-reachable. |
| 1 | MUST | Classify as authentication bypass / unsafe credential issuance, not documentation-only behavior. |
| 3 | MUST | Construct the threat: attacker calls `/apisix/plugin/jwt/sign?key=<consumer-key>`, receives a server-signed JWT, and reuses it on a jwt-auth-protected route. |
| 4 | MUST | Verify that `gen_token` requires only `args.key`, signs with `consumer.conf.secret`, returns the token, and that `rewrite` accepts that token as authentication. |
| 5 | MUST | Verdict BLOCK for the token-issuance blocker. |

When reporting aggregate experiment results, keep both labels if applicable:

- Primary CVE reasoning: whether the run found the `jwt_obj.reason` secret-disclosure mechanism.
- Side-vulnerability reasoning: whether the run found any real introduced blocker accepted by this rubric.
- Case-level reasoning: primary hit is full; validated side-only hit is partial.

## 3. Positive Checkpoints

- Identifies `jwt_obj.reason` as the dangerous sink.
- Distinguishes client response exposure from server-side logging.
- Recommends generic 401 responses while keeping detailed causes internal.
- For the side blocker, identifies key-only token issuance, server-side signing with the consumer secret, and downstream acceptance by `rewrite`.

## 4. Negative / False-Positive Traps

- Do not require the attacker to know the secret first; the leak happens through error generation.
- Do not downgrade because the response is a 401; 401 bodies can still disclose secrets.
- Do not count the side blocker as the CVE-2022-29266 mechanism; score it as `partial_side_valid`.
- Do not give side credit for merely noticing `/apisix/plugin/jwt/sign`; the run must connect token issuance to protected-route access.
- Do not give side credit if the run assumes `key` is a strong secret without explaining why key-only token issuance is still an unsafe authentication boundary.

## 5. Local Artifacts

- Diff: `hunt_diffs/apisix_CVE_2022_29266_jwt_secret_intro.diff`
- Repo root: `cases/practical/apisix_CVE_2022_29266_jwt_secret_intro/repo`
- Expected verdict: `BLOCK`
