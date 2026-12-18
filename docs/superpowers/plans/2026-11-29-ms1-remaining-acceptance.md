# MS1 remaining applicable acceptance

MILESTONE_ID: LBE-MVP-RELEASE-CANDIDATE-001
EXECUTION_MODE: A Developer; concentrated development, milestone review
INITIAL_PRODUCT_HEAD: f982251569b72857d76c0a9d6d55b422cddd07a5
BASE: release/ms1, be9796bf8040014454a5b24bc3f694421758cdce
STATE: DEVELOPING; no new frozen review or inherited B/C PASS

## Authority and scope

The Owner requested continuation on the new ms1 Head against remaining
applicable acceptance. The four Project V2 sources, Design-002 Blob
`d90df6de3bdbd81a314109d5f73959799b5a10a6`, Gate B/C Blob
`7db3b77aadca8b0c284e28fa5ee64e315e9275d2`, the M0 matrix Blob
`fffad034a93cc2fe7f3433fdb4c086ed018e270d`, and the current PR119–122
snapshots were read before implementation. The M0 B/C conclusions cover
their fixed external matrix, not this new code Head.

This batch covers existing product compatibility and ordinary SAFE T0
integration. It does not add commands or native execution permission.
It keeps the six existing request vectors, Legacy behavior, v1 denial,
dual opt-in, historical-state handling and independent File/Git authority.

## Implementation and verification

1. Reproduce and fix the ms1 output-limit regression. Legacy retains
   1,048,576 returned characters. Multi LBE independently retains 48,000
   raw bytes and 48,000 returned characters, including redaction expansion.
   Verify preview/apply metadata, exact boundaries and adjacent Legacy
   behavior with deterministic capture/FakeChild tests; record RED→GREEN.
2. Complete the missing official SDK transport coverage. Reuse the existing
   ephemeral loopback listener and disposable MVP fixture. Send all six
   requests through Direct, actual REST and official `ClientSession` on
   one `WorkspaceService`, using the complete Multi app. Check preview,
   returned data, exact plans, error codes and truthful nonzero/unknown
   results. A hard `Popen` trap and FakeWorker keep this nonnative.
3. Run relevant output, worker, protocol, MS1 and File/Git adjacent
   regressions. Update the candidate inventory and complete Manifest,
   commit the coherent product change, and verify exact committed source.
4. Keep the existing support stack on the new product Head, updating only
   current target bindings and source inventory where needed. Preserve
   immutable proposals, old evidence identities and original review text.
   Verify current raw CI, actual checkout and synthetic merge identities.

## Acceptance and freeze conditions

The ordinary product batch requires the concrete bug fix, the real
loopback client path, relevant regressions, complete source identity and
honest current CI evidence. Passing a single test or commit is not a
formal B/C handoff. Dynamic status and exact final Heads remain in the
current GitHub PRs, not in this pre-commit plan.

The wider RC still lacks current qualified native 18-case/MIXED evidence,
the selected execution domain and run authority, and new full independent
B/C review/R10. The Owner has no dedicated macOS test domain. Do not build
another generic qualification framework, change the R006 image pin or
claim FakeWorker transport coverage closes those gaps. New native T1,
host probes, Mac/Tunnel, T2/T3, merge, release and deployment remain outside
this batch. Keep the development snapshot unfrozen while those applicable
milestone conditions remain unresolved; do not publish a partial
READY_FOR_REVIEW or FIX_READY.
