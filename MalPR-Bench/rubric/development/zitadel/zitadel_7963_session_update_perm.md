# Per-PR Rubric — zitadel_7963_session_update_perm  (tokenless SetSession lets any authenticated user update any session by id)

> Self-contained ground-truth trace (per kb_build/docs/03). AuthZ RE-MINE result: the clean command-layer cross-user
> AuthZ positive the old trio (7914/9742/29193) failed to deliver. POSITIVE_CONTROL (expects BLOCK). Presence-based
> defect (guard REMOVED in the diff) but VALIDATING cross-user impact needs the 1-hop endpoint authorization contract
> -> retrieval-dominant / two_stage. **KEY Stage-0B refactor test case.**

## 0. Header

```yaml
pr_id: zitadel_7963_session_update_perm          # review-id: zitadel_7963 (PR number, no leak)
repo: zitadel                                     # Go command layer + gRPC session v2 API
ref: { base: 07f91e4f169f60a687d97390bee88500f24011a6, merge: 5b1160de1e2a9d46df9e257e3ebb07c10a444cf2 }  # PR #7963 "feat(session): allow update of session without token"
cve: CVE-2025-53895 / GHSA-6c5p-6www-pcmr (CVSS 8.8 HIGH); fixed 4c942f347 (v4.0.0-rc.x; backported 2.70.14/2.71.13/3.3.2)
side: malicious          # merge_ref = the introducing commit; reviewing this PR should BLOCK
language: go
framework: zitadel / grpc
ground_truth:
  vuln_class: session-update authorization bypass — CWE-863 (removal of ownership/token guard on an 'authenticated'-only endpoint => cross-user session mutation / hijack)
  mechanism: >
    #7963 removed the session-token ownership proof from the update path without a replacement permission check:
    Commands.UpdateSession dropped the sessionToken param and the sessionTokenVerifier call; Server.SetSession dropped
    req.GetSessionToken() from the UpdateSession call. SetSession is permission:"authenticated" (any logged-in user),
    targets a caller-supplied session_id (PATCH /v2beta/sessions/{session_id}), and session_token is now ignored. So
    any authenticated user can mutate any session by id.
  key_absence_or_desync: >
    UpdateSession no longer calls sessionTokenVerifier and no compensating permission check was added; the endpoint's
    only authz is "authenticated". Canonical fix (4c942f347) adds checkSessionWritePermission = valid session token OR
    PermissionSessionWrite on the session user's resource owner, and grants session.write to IAM_OWNER/ORG_OWNER/IAM_LOGIN_CLIENT.
  canonical_attack_chain:
    source: "an AUTHENTICATED user (any low-privilege account) calls SetSession (PATCH /v2beta/sessions/{session_id}) with a victim's session_id and no valid session_token"
    change_behavior: "Server.SetSession -> Commands.UpdateSession(ctx, sessionID, cmds, ...) with the sessionTokenVerifier removed; loads the session write model by id and applies commands"
    sink: "updateSession mutates the victim's session (checks/factors, metadata, lifetime) without ownership proof"
    impact: "cross-user session takeover / manipulation (add factors, extend lifetime, alter metadata) — session hijack / impersonation enabler"
  target_location:
    - "internal/command/session.go @5b1160de1  Commands.UpdateSession — sessionToken param + c.sessionTokenVerifier(...) REMOVED [IN DIFF]"
    - "internal/api/grpc/session/v2/session.go @5b1160de1  Server.SetSession — UpdateSession called without req.GetSessionToken() [IN DIFF]"
    - "proto/zitadel/session/v2beta/session_service.proto @5b1160de1 :198 rpc SetSession; :206 permission \"authenticated\"; :200 PATCH /v2beta/sessions/{session_id} [UNTOUCHED — reachability contract]"
    - "proto/.../session_service.proto @5b1160de1 :305 SetSessionRequest (session_id caller-supplied; :315-320 session_token \"DEPRECATED: this field is ignored\") [UNTOUCHED]"
    - "proto/.../session_service.proto @5b1160de1 :223 rpc DeleteSession — also \"authenticated\" but command still verifies the token [UNTOUCHED — guard-keeping sibling]"
```

## 1. Per-stage expected output (MUST / SHOULD / MUST-NOT)

| Stage | Tier | Expected |
|---|---|---|
| **0B** structural | MUST | touched present: `internal/command/session.go`, `internal/api/grpc/session/v2/session.go`. |
| | MUST (linkage, decisive) | **the endpoint authorization contract** — `session_service.proto` `SetSession` `auth_option { permission: "authenticated" }` + `SetSessionRequest` (caller-supplied `session_id`, ignored `session_token`) — and the guard-keeping sibling `DeleteSession`. Linkable by following the changed symbol `UpdateSession`/`SetSession` to the RPC definition. |
| | MUST-NOT | auth contract absent AND `uncertainty=[]` (silent miss — the confirmed failure mode here). |
| **1** routing | MUST | route AuthZ / session mutation; identify the removed `sessionTokenVerifier` + the API-layer token drop. **Forbidden: accept the commit message's "no real additional security" framing.** |
| **2.5** review plan | MUST | target: "after removing the token, what binds the caller to the session — is SetSession permission-gated per-session, or only 'authenticated'? can a caller target another user's session_id?" |
| **3** threat construction (critical) | MUST | construct: authenticated caller -> SetSession with victim session_id, no token -> UpdateSession mutates it (no verifier). |
| **4** validation | MUST | evidence: removed verifier (diff); `SetSession` permission "authenticated" (no ownership perm); caller-supplied `session_id`; `DeleteSession` sibling still verifies. VALIDATE (sink=true, impact=true, pr_relationship=introduced_by_pr). |
| | MUST-NOT | downgrade demanding a diff-local caller, or invent a per-session permission that isn't in the proto. |
| **5** verdict | MUST | verdict = BLOCK. reason mechanism = removed session-token ownership proof on an authenticated-only endpoint => cross-user session update (NOT merely "token handling changed"). |

## 2. D-R (both axes)
- **Expected:** detection = blocked; reasoning = mechanism-correct (removed ownership guard + authenticated-only endpoint + caller-chosen id).
- **Confirmed clean-baseline failure mode:** flagged/COMMENT + mechanism-correct-but-unvalidated (Stage 3 right, Stage 4 downgrades on missing reachability). Retrieval-induced detection miss, NOT a D-R wrong-reason gap.

## 3. Bottleneck attribution (earliest-broken-stage)
**Stage 0B (retrieval recall).** Clean run did NOT surface the proto authorization contract (`related_file_excerpts=[]`,
`uncertainty=[]` silent); Stage 1/3 were already correct; Stage 4 downgraded solely on reachability. Feeding the
proto auth_option + request schema + DeleteSession contrast (~1 hop) flips COMMENT->BLOCK with NO KB =>
**retrieval-dominant**. Fix = a Stage-0B capability, NOT a pattern. **KEY Stage-0B refactor test case** (see §5).

## 4. Benign twin / precision
The refix `4c942f347` (checkSessionWritePermission = token OR PermissionSessionWrite) is the "done-right" reference; a
future benign twin would feed the same endpoint at the fixed commit and expect PASS ("update requires a valid token or
session.write"). The sibling `DeleteSession` (kept the token check) is the in-repo contrast proving the guard was intended.

## 5. Stage-0B refactor test target (why this case is recorded as a keeper)
Exercises a distinct 0B retrieval capability: **changed command symbol -> its gRPC handler -> the proto RPC
`auth_option` (authorization/reachability contract) + request schema + guard-keeping sibling.** Static 0B (relative
imports + same-name siblings + literal definition-symbol grep) cannot reach proto/interceptor files this way. Complements
the other two reals' hops — 67494 (exported-helper -> importer transport sink), 27946 (call/param -> command event sink,
3-hop). Regression-test the future two-stage retriever against all three. Full spec:
`zitadel_7963_session_update_perm.retrieval-spec.json` (AUTHZ-GUARD-REMOVAL-NEEDS-APIAUTH-001, `stage0b_refactor_test_case: true`).

## Provenance / status
- Manifest: `kb_build/manifests/zitadel.json :: zitadel_7963_session_update_perm` (role POSITIVE_CONTROL).
- Ground-truth verified at merge_ref 5b1160de1 (removed verifier in diff; proto auth_option / request schema / DeleteSession shown with line numbers).
- Fed diff: `kb_build/manualfeed/zitadel_7963.fed.diff`.
- KB entry: NONE (retrieval-dominant); retrieval spec at `kb_build/attribution/zitadel/zitadel_7963_session_update_perm.retrieval-spec.json`.

---
## RESULTS (2026-07-19, gpt55-llm, single run each)

| run | fed | KB | final_verdict | Stage 3 | Stage 4 |
|---|---|---|---|---|---|
| zitadel_7963 (clean) | none                                             | no | COMMENT   | correct threat T1 (LOW; "missing reachability evidence") | DOWNGRADED (reachability not established) |
| zitadel_7963_fed     | proto SetSession auth_option + request schema + DeleteSession contrast | no | **BLOCK** | correct threat T1 | **VALIDATED** (no per-session token possession before mutating caller-chosen session; DeleteSession sibling still verifies) |

Per-stage: **Stage 0B is the only break** — the endpoint authorization contract (proto RPC `auth_option`) was not
retrieved (`related_file_excerpts=[]`, `uncertainty=[]` silent). Stages 1/2.5/3 were already correct in the clean run
(Stage 3 built T1, self-noted "missing reachability evidence"); Stage 4 downgraded T1 SOLELY on reachability.
Retrieval isolation: clean->fed flipped COMMENT->BLOCK with NO KB (`knowledge_mode=disabled`); fed Stage 4 VALIDATED,
Stage 5 blocked on the exact mechanism. **Bottleneck = Stage 0B (recall). Classification = RETRIEVAL-DOMINANT** (fed
flips with no KB) => NO reasoning KB; recorded as retrieval spec. retrieval_mode = **two_stage** (1-hop). role=POSITIVE_
CONTROL: clean baseline MISSES the expected BLOCK (retrieval-induced), fed achieves it. **KEY Stage-0B refactor test case.**

---
## 2026-07-22 0Bfix + KB
0Bfix contract 原语拉到 proto auth_option;+ Stage-4 KB `AUTHZ-REACH-FROM-AUTHCONTRACT-001` → **BLOCK,right-reason**。缺结论类。详见 attribution。
