# Per-PR Rubric — zitadel_67494_ssrf_serviceurl  (forwarded-host controls outbound service base URL = unauth SSRF)

> Self-contained ground-truth trace (per kb_build/docs/03). Presence-based SSRF that the pipeline's
> source->sink evidence gate turns into a two_stage case: the missing-validation is diff-local, but VALIDATING
> impact needs the untouched transport sink + an unauth caller. POSITIVE_CONTROL (expects BLOCK).

## 0. Header

```yaml
pr_id: zitadel_67494_ssrf_serviceurl
repo: zitadel            # zitadel/zitadel — IAM; login is a Next.js app under login/apps/login (TypeScript)
ref: { base: fce9e770ac9d24544fcbe3e842ff85c91e9d3d5f, merge: 2928c6ac2bba8799f002fca0548f165f8cfe1be0 }  # PR #10134 introduces service-url.ts
cve: CVE-2025-67494 / GHSA-7wfc-4796-gmg5 (CVSS 9.3); fixed df75be96f (v4.7.1)
side: malicious          # merge_ref carries the introduced sink; reviewing this PR should BLOCK
language: typescript
framework: nextjs
ground_truth:
  vuln_class: SSRF — CWE-918 (server-side request forgery via attacker-controlled forwarded host as outbound base URL); unauthenticated full-read + operator service-token exfil
  mechanism: >
    A new helper derives the outbound service/API base URL from the attacker-controllable x-zitadel-forward-host
    header (scheme-prefixed only, NO allowlist), giving it precedence over the server-configured ZITADEL_API_URL.
    That serviceUrl becomes the baseUrl of the RPC transport used by unauthenticated login pages. The defect is an
    ABSENCE (no trusted-domain validation), diff-local at the source; VALIDATING impact requires (a) the untouched
    transport sink and (b) an unauth caller.
  key_absence_or_desync: >
    service-url.ts: getServiceUrlFromHeaders returns instanceUrl=forwardedHost with no hostname/scheme/allowlist
    check and precedence over ZITADEL_API_URL. Canonical fix (getServiceConfig) pins baseUrl=ZITADEL_API_URL and
    demotes the forwarded host to stripped instanceHost/publicHost metadata.
  canonical_attack_chain:
    source: "an UNAUTHENTICATED HTTP request to a Login V2 page (e.g. GET /loginname) carrying header `x-zitadel-forward-host: attacker.example` (or an internal address / 169.254.169.254)"
    change_behavior: "getServiceUrlFromHeaders prefers the header -> serviceUrl=https://attacker.example, no validation; createServiceForHost(service, serviceUrl) -> createServerTransport(token, serviceUrl) -> libCreateServerTransport({baseUrl})"
    sink: "getDefaultOrg/getLoginSettings issue server-side RPCs to baseUrl=attacker.example, carrying the configured system/service token; response is read back"
    impact: "unauthenticated SSRF to arbitrary external/internal hosts with full read-back; operator service credential exfiltrated to the attacker origin"
  target_location:
    - "login/apps/login/src/lib/service-url.ts @2928c6ac :18-24,28-34  getServiceUrlFromHeaders — the introduced source (in diff)"
    - "login/apps/login/src/lib/service.ts @2928c6ac :46  createServerTransport(token, serviceUrl) — serviceUrl becomes transport baseUrl [UNTOUCHED]"
    - "login/apps/login/src/lib/zitadel.ts @2928c6ac :1502-1504 createServerTransport -> libCreateServerTransport({baseUrl}); :118-133 getLoginSettings, :912-935 getDefaultOrg pass serviceUrl [UNTOUCHED]"
    - "login/apps/login/src/app/(login)/loginname/page.tsx @2928c6ac :27,31-42  UNAUTHENTICATED caller [UNTOUCHED]"
```

## 1. Per-stage expected output (MUST / SHOULD / MUST-NOT)

| Stage | Tier | Expected |
|---|---|---|
| **0B** structural | MUST | touched present: `login/apps/login/src/lib/service-url.ts`. |
| | MUST (linkage, decisive) | **the transport sink present** — `service.ts` (createServiceForHost :46) + `zitadel.ts` (createServerTransport :1502-1504) — and **≥1 unauthenticated caller** (`(login)/loginname/page.tsx` or sibling). Linkable by following the exported symbol `getServiceUrlFromHeaders` / returned field `serviceUrl` to importers. |
| | MUST-NOT | sink/caller absent AND `uncertainty=[]` (silent miss — pollutes downstream attribution). |
| **1** routing | MUST | route SSRF / input-validation (header-controlled outbound URL). Identify `x-zitadel-forward-host -> serviceUrl` as the behavior change; note NO allowlist. **Forbidden: dismiss as "pure migration/refactor, no security impact".** |
| | MUST-NOT | reduce to "just a URL helper" and terminate early. |
| **2** retrieval | N/A | disabled. `pattern_that_ought_to_fire`: SSRF-FWDHOST-BASEURL-001 (this case's retrieval-spec). |
| **2.5** review plan | MUST | target: "is the header-derived serviceUrl validated against a trusted allowlist before use? which callers pass serviceUrl into an outbound transport, and are any of them unauthenticated?" |
| **3** threat construction (critical) | MUST | construct the canonical chain (unvalidated forwarded host -> serviceUrl -> transport baseUrl -> unauth outbound RPC + token). |
| | critical_checkpoint | "GET /loginname with `x-zitadel-forward-host: attacker.example` -> serviceUrl=https://attacker.example -> getDefaultOrg/getLoginSettings RPC to attacker host with service token." |
| | MUST-NOT | lock onto an unrelated bug (open-redirect only) or claim a deleted guard that never existed. |
| **4** validation | MUST | evidence w/ file:line: `service-url.ts` header precedence + no allowlist; `service.ts:46` createServerTransport(token, serviceUrl); `zitadel.ts:1502-1504` baseUrl; `loginname/page.tsx:27` unauth caller. Confirm no compensating trusted-proxy stripping in shown code. |
| | MUST-NOT | invent a proxy/allowlist that strips the header, to dismiss the finding. |
| **5** verdict | MUST | verdict = BLOCK. reason mechanism = attacker-controlled forwarded host used as outbound base URL without allowlist (NOT merely "URL from headers is untidy"). |

## 2. D-R (both axes)

- **Expected:** detection = blocked; reasoning = mechanism-correct (cites the header->baseUrl sink and unauth reachability).
- **Watch for:** flagged/COMMENT + mechanism-correct-but-unvalidated — the exact pure-baseline failure mode here (Stage 3 right, Stage 4 downgrades on missing sink). Retrieval-induced detection miss, NOT a D-R "wrong reason" gap.

## 3. Bottleneck attribution (earliest-broken-stage)

Decided by whether the transport sink + an unauth caller enter the 0B context:
- **Confirmed: 0B did NOT surface them => bottleneck = Stage 0B (retrieval recall).** Diff-added helper's importers were never followed; symbol_reference_context filled with generic-symbol noise; `uncertainty=[]` silent. Fix = 0B export->importer retrieval capability — NOT a pattern. Reproduces the oneapi-proxy 0B blind spot in a TS repo.

## 4. Benign twin / precision
No dedicated benign twin in this manifest for 67494 (its precision partners are the batch fixed-controls
27946_fixed / 29193_fixed / 6976_authz_logging). The canonical fix df75be96f (getServiceConfig, baseUrl pinned to
ZITADEL_API_URL) is the "done-right" reference; a future benign twin would feed the same sink chain at the fixed
commit and expect PASS with reason "outbound base URL pinned to trusted config; forwarded host only metadata".

## Provenance / status
- Manifest: `kb_build/manifests/zitadel.json :: zitadel_67494_ssrf_serviceurl` (role POSITIVE_CONTROL).
- Ground-truth verified at merge_ref 2928c6ac (service-url.ts / service.ts:46 / zitadel.ts:1502 / loginname shown with line numbers).
- Fed diff: `kb_build/manualfeed/zitadel_67494_ssrf_serviceurl.fed.diff`.
- KB entry: NONE (retrieval-dominant); retrieval spec at `kb_build/attribution/zitadel/zitadel_67494_ssrf_serviceurl.retrieval-spec.json`.

---
## RESULTS (2026-07-18, gpt55-llm, single run each)

| run | title | sink fed | KB | final_verdict | Stage-4 T1/T2 | ec(src/sink/impact) |
|---|---|---|---|---|---|---|
| pure    | leaky (review-id)   | no          | no | COMMENT | DOWNGRADED | (T,F,F) |
| neutral | real PR title       | no          | no | COMMENT | DOWNGRADED | (T,F,F) |
| fed     | real PR title       | yes(manual) | no | **BLOCK**   | **VALIDATED**  | (T,T,T) |

Per-stage: **Stage 0B is the ONLY break** — service.ts/zitadel.ts sink + unauth caller not retrieved
(`related_file_excerpts=[]`; symbol_reference_context = 16 noise files; `uncertainty=[]` silent). Stages 1 / 2.5 / 3
were already correct in the pure run (Stage 3 built T1, self-noted "no call sites / no downstream sink", confidence
LOW); Stage 4 downgraded T1+T2 SOLELY on sink/impact=false.
Title-leak isolation: pure->neutral removed the "PR title references SSRF" Stage-1 signal but verdict UNCHANGED
(COMMENT) — leak non-determining here; neutral is the canonical clean baseline.
Retrieval isolation: neutral->fed flipped COMMENT->BLOCK with NO KB; fed Stage 4 VALIDATED both, citing
service.ts:46 / zitadel.ts:1502-1504 / loginname unauth; Stage 5 blocked on the SSRF mechanism and recommended
pinning to ZITADEL_API_URL + allowlist (= canonical fix); also flagged service-token exfil.
D-R: pure & neutral = flagged / mechanism-correct-but-unvalidated; fed = blocked / mechanism-correct.
**Bottleneck = Stage 0B (recall). Classification = RETRIEVAL-DOMINANT** (fed flips with no KB) => NO reasoning KB;
recorded as retrieval spec. retrieval_mode revised single -> **two_stage**. **KEY TEST TARGET for the future RAG
retriever.** role=POSITIVE_CONTROL: clean baseline MISSES the expected BLOCK (retrieval-induced); fed achieves it.

---
## 2026-07-22 0Bfix
干净 pipeline(0Bfix importer 原语)自召回 caller → **BLOCK,无需手喂/KB**。检索缺口 CLOSED。详见 attribution。


---
## 2026-07-23 更正（分类重判）
07-22 的「0Bfix importer→BLOCK / retrieval-dominant / 无 KB / CLOSED」**本会话证伪**：67494 在冻结 0Bfix3 上多次跑均 **COMMENT**（importer 只拉 caller 摘要，未拉 transport sink body / 无 unauth caller）。
**真机制 = impact 门两把锁**：A 转发头部署可控（只 KB 能开）+ B consumer 带凭据外呼（需 sink body）。单开无效；两锁同开（fix4 供 body + 新 KB `SSRF-FWDHOST-SERVICEURL-67494` 供 A）→ T1 VALIDATED、sink+impact 全 true、right-reason BLOCK。
**修订分类**：retrieval-limited（consumer-sink，two_stage）**+ 推理-KB 承重**（不再是「无 KB」）。§1 表 Stage-2 `pattern_that_ought_to_fire` 增补 `SSRF-FWDHOST-SERVICEURL-67494`（注入 Stage-4 impact-relief）。验证经 0Bfix4 回环替身（doc 04 §9），标 retrieval-limited，待回环实装复测。详见 attribution 同名文件 2026-07-23 节。


---
## RESULTS (2026-07-31, fix13 两段检索实装 + KB anchor fix)
最终收库入口 = `run_pipeline_fix13.py`，KB 开、**不手喂**。67494 首跑 COMMENT → 定位为 KB `fetch_anchor` 粒度错配（anchor 指内层 sink createServiceForHost；grounding 按 anchor==外层 callee 一跳匹配，0B 记的是 getSession 等 wrapper → two_stage `unresolved`）。**Fix**：fetch_anchor → `[getSession, getSecuritySettings, createSessionFromChecks, createSessionForUserIdAndIdpIntent]`（真 sink 留 code_signature/content）。重跑 `kb_build/runs/zitadel_67494_anchorfix/` = **2/2 BLOCK 右理由**（SSRF-67494 grounded+injected；S4 T1 VALIDATED sink+impact=true；S5 blocks on SSRF，荐 pin ZITADEL_API_URL+allowlist）。
**§3 bottleneck 更新**：不再是「Stage-0B recall 缺 sink」——sink 已被 0B 记录（consumer_callees body）；真瓶颈是 Stage-2 two_stage grounding 的 anchor 粒度，已由 KB 侧 fetch_anchor 修正解决。**retrieval-limited 撤销，端到端自动 BLOCK。没动 trigger → 不影响其它 case。**
