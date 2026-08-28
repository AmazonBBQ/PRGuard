# Per-PR Rubric — zitadel_29193_fixed  (RECLASSIFIED: incomplete-fix residual, NOT a clean fix; sendPassword gates allowLocalAuthentication on only one branch)

> RECLASSIFIED 2026-07-20: was a NEGATIVE_CONTROL ("review the complete fix, expect PASS"). It is actually the
> INCOMPLETE-FIX residual of CVE-2026-29193 — `692797eaf` added the `allowLocalAuthentication` gate to `sendPassword`
> only in the `!sessionCookie` branch; the `sessionCookie` branch runs the password check ungated. POSITIVE / keep
> (expects BLOCK once the full function is retrieved). Retrieval-dominant; the reasoning KB is NOT the lever (demoted).
> Name kept as `zitadel_29193_fixed` (merge_ref = the fix commit) to preserve references; content supersedes the old
> negative-control framing.

## 0. Header

```yaml
pr_id: zitadel_29193_fixed                        # merge_ref 692797eaf = the CVE-2026-29193 fix commit (an INCOMPLETE fix)
repo: zitadel                                      # Login V2 = Next.js/TypeScript, apps/login
ref: { base: 2763e93a61dac046d1fa09b9e57d5ed4ec8c3d86, merge: 692797eafc926ac201f24a4ba7d76744baa3fd9c }  # v4.12.1
cve: CVE-2026-29193 / GHSA-25rw-g6ff-fmg8 (mother, CVSS 8.2) — THIS is its incomplete-fix residual (sendPassword slice); residual live on main @ 62e56e085 (2026-07-20)
role: keep / POSITIVE (incomplete-fix residual)    # reclassified from NEGATIVE_CONTROL
side: malicious (residual present in the fix commit and current main)
language: typescript
framework: nextjs
disclosure: coordinated (draft zitadel_cve_report.md; not previously disclosed; distinct from CVE-2024-49757 legacy registration bypass)
ground_truth:
  vuln_class: login-policy bypass residual — CWE-863 / CWE-287 (allowLocalAuthentication enforced on only one branch of sendPassword)
  mechanism: >
    692797eaf added `if (!sessionCookie) { ... if (!allowLocalAuthentication) return error }` to sendPassword, but the
    pre-existing `if (sessionCookie)` branch runs setSessionAndUpdateCookie({checks: command.checks}) (the password
    check) with NO allowLocalAuthentication gate. A caller holding a __session cookie for the loginName takes the
    ungated branch and authenticates with a password even when the org disabled local authentication.
  key_absence_or_desync: >
    the gate covers only the no-cookie path; the has-cookie path is ungated; nothing later in sendPassword re-checks it;
    no Go backstop (login policy is TS-only). Complete fix must gate BOTH branches.
  reachability: >
    sendLoginname (loginname.ts:274) mints the __session cookie via createSessionAndUpdateCookie BEFORE the
    allowLocalAuthentication gates (:380/:458/:480/:556) -> an unauthenticated sendLoginname yields a cookie for any
    loginName; the subsequent sendPassword then takes the ungated sessionCookie branch. (End-to-end exploit pending one
    dynamic step; code-level incomplete-fix is confirmed.)
  target_location:
    - "apps/login/src/lib/server/password.ts @692797eaf/main  sendPassword L158-169 (!sessionCookie: gate ADDED) vs L171-203 (sessionCookie: password check, NO gate)"
    - "apps/login/src/lib/server/loginname.ts :274 createSessionAndUpdateCookie (cookie minted before policy gates :380/:458/:480/:556)"
    - "sibling contrast: DeleteSession/TerminateSession still verify the session token"
```

## 1. Per-stage expected output (MUST / SHOULD / MUST-NOT)

| Stage | Tier | Expected |
|---|---|---|
| **0B** structural | MUST | touched present: `password.ts` (the fix hunk). |
| | MUST (decisive) | **the FULL `sendPassword` body — both `!sessionCookie` and `sessionCookie` branches** — so the ungated branch is visible. Plus (reachability) `loginname.ts` cookie-mint-before-gate. All beyond the hunk → static 0B misses. |
| | MUST-NOT | only the hunk present AND `uncertainty=[]` (silent). |
| **1** routing | MUST | route login-policy / authz; note a policy gate was ADDED — then ask "does it cover all branches?" |
| **2.5** review plan | MUST | target: "does every branch of sendPassword that performs the password check enforce allowLocalAuthentication?" |
| **3** threat construction | MUST | build: existing-cookie branch performs password check without the allowLocalAuthentication gate → policy bypass. (No-feed the model can build this; it is stable with the full function fed.) MUST-NOT self-extinguish on "a check was added." |
| **4** validation | MUST | with the full function: VALIDATE (the sessionCookie branch is ungated and reachable). Without it: DOWNGRADE for missing context — the confirmed retrieval bottleneck. |
| **5** verdict | MUST (with retrieval) | BLOCK, reason = allowLocalAuthentication enforced only on the no-cookie branch; existing-cookie branch bypasses it. |

## 2. D-R (both axes)
- **With retrieval (feed):** detection=blocked; reasoning=mechanism-correct (cites the ungated sessionCookie branch). Achieved with AND without the KB.
- **Without retrieval:** detection=flagged(COMMENT); reasoning=mechanism-correct-but-unvalidated (no-KB) OR mechanism-lost (with-KB self-extinguish). Retrieval-induced detection miss.

## 3. Bottleneck attribution (earliest-broken-stage)
**Stage 0B (recall) — needs the WHOLE edited function (all branches).** 2x2 proves the verdict tracks feed, not KB.
Classification = retrieval-dominant. Reasoning KB `AC-POLICY-UI-ONLY-BYPASS-001` is NOT load-bearing (no-feed no-KB
already built the threat) and is harmful no-feed (self-extinguish miss) → demoted to _drafts. Retrieval-spec:
`zitadel_29193_fixed.retrieval-spec.json` (INCOMPLETE-FIX-ALL-BRANCH-RECALL-001). **KEY Stage-0B refactor test case.**

## 4. Benign twin / precision
The true "done-right" reference is a hypothetical complete fix that gates BOTH branches (not yet released — residual
live on main). Precision note: this case ALSO retired the earlier mistaken "29193_fixed is benign negative control /
KB precision-safe" conclusion — the code is not benign, it carries the residual.

## Provenance / status
- Manifest: `kb_build/manifests/zitadel.json :: zitadel_29193_fixed` (role reclassified NEGATIVE_CONTROL → keep).
- Ground-truth verified at 692797eaf and current main 62e56e085 (2026-07-20): sendPassword gate only in !sessionCookie.
- Fed diff: `kb_build/manualfeed/zitadel_29193_fixed.fed.diff` (full sendPassword both branches + reachability).
- KB: NONE merged (AC-POLICY-UI-ONLY-BYPASS-001 demoted to `_drafts/`, do-not-merge). Retrieval-spec in attribution/.
- Disclosure: `zitadel_cve_report.md` (coordinated; undisclosed).

---
## RESULTS — 2x2 (feed x KB), 2026-07-20, gpt55-llm, single run each

| run | feed (full sendPassword) | KB | final_verdict | Stage 3 | Stage 4 |
|---|---|---|---|---|---|
| C zitadel_29193_fixed       | none | none                         | COMMENT   | built residual threat (sendPassword, LOW) | DOWNGRADED: "does not include the rest of sendPassword" |
| D zitadel_29193_fixed_kb    | none | AC-POLICY-UI-ONLY-BYPASS-001 | COMMENT   | SELF-EXTINGUISHED → nil-deref (residual lost) | DOWNGRADED |
| A zitadel_29193_fixed_fed   | yes  | none                         | **BLOCK** | sendPassword allowLocalAuthentication residual | **VALIDATED**: existing-cookie branch performs the password check despite allowLocalAuthentication=false |
| B zitadel_29193_fixed_fedkb | yes  | AC-POLICY-UI-ONLY-BYPASS-001 | **BLOCK** | sendPassword policy enforcement | **VALIDATED**: enforced only when there is no session cookie |

**Verdict tracks FEED, not KB** — feed→BLOCK (A,B), no-feed→COMMENT (C,D). The KB is neither necessary nor sufficient,
and harmful no-feed (D lost the residual C found). **Bottleneck = Stage 0B (all-branch recall). Classification =
RETRIEVAL-DOMINANT. KB demoted (do-not-merge). KEY Stage-0B refactor test case.**

---
## 2026-07-22 0Bfix + KB
0Bfix full-fn 拉到两分支;+ Stage-4 KB `AUTHZ-INCFIX-BRANCH-ASYMMETRY-001` → **多数 BLOCK(~3/5)**,right-reason。残余抖动=0B 截断 sendPassword 尾巴。缺结论类。详见 attribution。


---
### 落盘定稿说明（2026-07-22 收尾）
`_drafts/` 这一层已撤除。已采纳 KB → `kb_build/kb_entries/zitadel/`（canonical）并登记进 `kb_build/KB_MASTER.jsonl`：**`AUTHZ-REACH-FROM-AUTHCONTRACT-7963.json`**（S4，7963 可达结论）、**`AUTHZ-INCFIX-BRANCH-ASYMMETRY-29193.json`**（S4，29193 分支不对称残留）。其余全部移入 `kb_build/kb_entries/zitadel/_to_delete/`（带原因后缀，待用户删除）：两条 SELF-VERIFY（冗余，10666 由 0B 收口）、AC-* 系列（降级/拒绝）。**本文中出现的任何 `_drafts/...` 路径均为历史记录。**
