# Decision 0001: native Kensington transport adapter

**Status:** Accepted by the user on 2026-08-11.

## Decision

Choose Path B: adapt the native protocol implementation in
`synaTudorMiS` behind a new Kensington transport backend. The backend will
select physical `MI_01`, issue only allowlisted capture-confirmed transfers,
and expose endpoint `0x83` events. The first implementation work remains
offline and mock-backed.

The supplied Windows DLL is not placed in the Linux runtime path. A UMDF1
host remains a fallback only if a later offline gap proves that a required
opaque operation cannot be reproduced safely.

## Why this path fits the evidence

* The Windows package is a proprietary UMDF1 COM driver, so hosting it would
  require a substantial framework/lifecycle emulation layer rather than a
  narrow wrapper.
* The captures confirm an endpoint-zero transport and seven-byte `0x83`
  events, while `synaTudorMiS` already contains the closest native
  Tudor/TLS/BMKT state machines.
* The match/non-match traces provide a redacted offline divergence fixture
  without requiring a Linux vendor request.
* A native backend is easier to test with synthetic and recorded metadata,
  easier to audit for secret handling, and avoids redistributing or executing
  the proprietary Windows binary.

## Alternatives considered

| Path | Advantages | Costs and rejection conditions |
| --- | --- | --- |
| A: host UMDF1 | Highest chance of reproducing opaque Windows behavior | Large COM/WDF emulation scope, proprietary runtime dependency, difficult lifecycle/security testing, and poor long-term maintenance; use only if native reproduction reaches a documented hard blocker |
| B: native adapter | Reuses the existing protocol/session/BMKT work, supports offline fixtures, and keeps the runtime auditable | Transport and TLS dialect are now proven offline; pairing material and live integration remain gated |
| C: narrow hybrid | Could isolate one genuinely opaque operation | No such operation has been isolated; it would inherit proprietary-runtime and secret-handling risks without current evidence |

## Required gates and fallback triggers

1. Implement and test the offline transport backend before any live vendor
   request.
2. Run the read-only Linux topology/access probe without detaching `MI_00`.
3. Ask for explicit approval immediately before the first allowlisted,
   capture-confirmed non-mutating command.
4. Stop and revisit Path A or a narrowly scoped Path C only if offline
   evidence shows that a required operation is opaque, essential, and cannot
   be reproduced with the native implementation without guessing.
5. Do not attempt pairing, enrollment, deletion, reset, firmware, or ownership
   changes under this decision; those require their own user checkpoint.

This decision does not claim that the captured response is plaintext BMKT or
that Windows and Linux pairing material are interchangeable.
