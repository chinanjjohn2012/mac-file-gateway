# MS1 Rebase and Continuation Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans in the current A Developer session. Read-only technical helpers do not replace independent B/C reviews.

**Goal:** Continue the existing product candidate from current release/ms1 while retaining its complete prerequisite history and MS1's working capabilities.

**Architecture:** Rebase the complete PR119 history from the actual shared ancestor onto fixed MS1, preserving the existing merge topology. Restack the nine support commits across PR120, PR121 and PR122, then update only current-target bindings; retain historical evidence identities and all execution permissions. The complete local replay is the content-validation reference; the remote PR119 will carry one cumulative integration commit on MS1, with all original history retained in four backup refs.

**Tech Stack:** Git, Python, existing Gateway/WorkspaceService, pytest and the pinned MCP SDK.

**Spec:** User direction on 2026-11-29: rebase the code onto ms1 and continue. Product Design-002 Git Blob d90df6de3bdbd81a314109d5f73959799b5a10a6; ICR-V2.0, GHRH-2.0, ETP-V2.0; existing current PR scope and authority.

## Global Constraints

- MILESTONE_ID: MS1-REBASE-CONTINUATION-20261129.
- MS1 base: be9796bf8040014454a5b24bc3f694421758cdce.
- Actual shared ancestor: 2f163eeb83fc2f984354dc6d231a614dca5aa9af.
- Product source: PR119 33c30b6c2710cac0f8533370c1ca42f31ef6747a; 579 commits after the ancestor, including one merge.
- Support source: PR120 299bcaff1c075396d205caa450344f7246350d62; PR121 22bae3bf359ccc0678a6f691b1e8188a4872cee2; PR122 9f9fd7605fc1a567d95204f7378f68994cd1649f.
- Preserve old commits/reviews and record old-to-new identities. Old PASS never becomes new PASS automatically.
- Preserve existing native, host, integration and release gates. No new native Python/Pipenv/Go T1, Mac/Tunnel use, production change, merge, tag or release.
- Preserve MS1's Legacy command support, 1048576-character output cap, Git queries/diff/logging, source-path visibility and explicit sensitive-content grants/audit behavior.
- No unrelated auxiliary security features or new research matrix.

## Review Focus

- Replaying only the 358 commits above PR119's former Base would omit 221 prerequisite commits.
- Workspace identities must remain configured IDs even where directory basenames are equal; grants must not cross workspaces.
- ApprovalListener and WorkspaceService cleanup must both occur on normal and exceptional CLI exits; check mode and T0 tests must not start a real approval socket.
- Manifest must cover the final complete merged source without losing MS1-only files or candidate-only files.
- Support tools must distinguish new target source identities from immutable historical evidence and continue to deny actual execution.

## Task 1: Preserve identities and replay complete product history

- [x] Read all four current Project rule sources and verify their exact SHA256 values.
- [x] Directly read exact current PRs, reviews, contracts, branch graph and source changes.
- [x] Create an isolated checkout and verify old product Head/Tree/Manifest with G05.
- [x] Rebase all 579 product commits with merge topology retained onto fixed MS1.
- [x] Resolve actual source conflicts by retaining both applicable contracts; regenerate Manifest after source integration.
- [x] Compare all MS1-only and product-only files and review every overlapping source change.

## Task 2: Close the actual compatibility seams

Files: gateway/core.py, executor.py, mcp_multi.py, multi_cli.py, multi_fields.py, workspaces.py, workspaces_config.py; README.md; affected tests; MANIFEST.sha256.

- [x] Confirm configured workspace_name reaches each Gateway and grant status remains per workspace.
- [x] Keep approval-listener lifecycle and product service lifecycle together.
- [x] Correct the existing CLI status test to replace the new listener as well as uvicorn.
- [x] Exercise normal/exceptional shutdown and check mode through deterministic substitutes.
- [x] Run applicable existing command, sensitive-grant, Workspace, configuration, MVP FakeWorker/SDK and Git/File adjacent regression.
- [x] Record actual interpreter/dependency identity, PASS/FAIL/SKIP/NOT_RUN and raw logs.

## Task 3: Restack the active support chain

- [ ] Replay the nine support commits across PR120 -> PR121 -> PR122 onto the final new product Head.
- [ ] Update current-target Head/Tree fields in the six RC119 support tools and input template; do not globally replace historical SHAs.
- [ ] Keep immutable design documents unchanged and all run-authorization results false.
- [ ] Regenerate each final support Manifest and run the corresponding existing static regression.

## Task 4: Publish the coherent development state

- [x] Preserve four exact old remote Heads in recoverable backup refs.
- [ ] Recheck remote refs and use explicit expected-SHA leases for updates.
- [ ] Retarget PR119 to release/ms1; keep the three support PRs on their existing parent branches.
- [ ] Publish complete rebased history and necessary compatibility fixes, with immutable source mapping.
- [ ] Read back actual GitHub Head/Base/Tree and original current CI results.
- [ ] Update A development status and remaining blockers; no automatic formal review request.

## Acceptance and Freeze Conditions

Rebase completion requires all four current branches to descend from the fixed MS1 base, preserved active stack topology, resolved source/Manifest conflicts, verified MS1 capabilities, accurate support target bindings and remote lease/readback proof. Product native/integration evidence and independent current full acceptance remain separate. FREEZE_READY remains NO while applicable milestone work or necessary current validation is unresolved.


## Execution Checkpoint Before Remote Publication

This file is a source-controlled implementation checkpoint, not the current PR handoff. Dynamic Head/Base/Tree, CI and review status are authoritative in the GitHub PR.

- Complete local replay result: 5299482d8eb2ce065bfb8076c127dd095c82ab0f, Tree 6ae6bc9adb02590a32b670227350f52312d30c2b. This is a local Git identity, not a claim that GitHub has observed it.
- All 579 original commits have an old-to-new mapping. Six Manifest-only corrections became content-empty after full regeneration, leaving 573 local commits and the one original merge topology; no product source change was omitted.
- Local old-product -> rebased-source comparison has exactly the same 39 changed paths as ancestor -> MS1. For 37 of 38 non-Manifest paths, added/deleted lines exactly match the MS1 delta. The remaining Workspace status line has only the indentation needed by the newer dictionary shape.
- A internal static check found 42 existing WorkspaceService methods unchanged, the constructor adding only configured workspace_name, and status adding sensitive_grants. 89 product runtime/HTTP/state/workflow blobs are unchanged from the original candidate.
- Additional compatibility work: fake the approval listener in the preexisting CLI status test; add per-Workspace grant and listener lifetime regressions; scope the README's 1 MiB output description to Legacy and retain the Multi MVP's 48000-byte / 48000-character caps.
- Initial targeted run: 13 passed, 3 explicitly deselected real-listener cases, one Starlette/AnyIO deprecation warning. Broader selected product/MS1/SDK/Git/File regression: 758 passed, one identical warning. These runs used local source before the final documentation/Manifest commit; the final committed source is revalidated before publication.
- Local test environment: Linux, CPython 3.12.14; dependency versions constrained by the existing 36-version Ubuntu source lock (including mcp 2.3.0). CPython 3.12 platform wheel bytes are not claimed to be the original CI's CPython 3.13 wheel identities or full third-party provenance.
- Existing cumulative EOF-whitespace diagnostics in ten files predate this rebase. The new integration delta has no whitespace errors. No unrelated source cleanup was added.

Ruling: Publish PR119 as one cumulative integration commit on fixed MS1, retaining the four original Head backup refs and the complete locally verified replay. The available Git command transport has no write credential; the authenticated connector can create exact Git Trees and commits, but cannot upload the original local commit objects. This keeps the requested code baseline and recoverability without falsely claiming per-commit Git object identity on GitHub. Cost: PR119's active history is consolidated; original history remains in backup/ms1-rebase-20261129-pr119 (and the three corresponding support backups).

Ruling: Keep all existing workflow bytes and native guards unchanged. Existing GitHub CI results will be reported at their actual grade, including any strict R006 failure; no image pin, gate or native-run permission is changed to obtain GREEN.

Ruling: Reuse existing capability tests and add only integration-seam regressions. These test findings are A development evidence, not independent B/C acceptance, and cannot close native/R10/integration gaps.
