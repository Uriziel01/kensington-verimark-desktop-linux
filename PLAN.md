# Kensington VeriMark `047d:00f2` Linux support plan

## Objective

Add safe, maintainable Kensington VeriMark Desktop K62330WW (`047d:00f2`) support to `libfprint`/`fprintd`, ending with real enrollment and verification on Bazzite. A valid result must accept an enrolled finger and reject a deliberate non-match; touch or FIDO presence alone is not authentication.

The current preferred route is to reuse `synaTudorMiS`'s native Tudor/TLS/BMKT implementation and add the Kensington transport. A UMDF1 host remains a fallback, not the starting point. The evidence behind that choice is preserved in [FINDINGS.md](FINDINGS.md).

## How agents will be used

Every numbered step below is a separate work package owned by a fresh agent. Agents are not kept alive across steps and do not silently expand their scope. Because most steps depend on evidence from the preceding step, they should not all be spawned at once.

The coordinator will:

1. Spawn only the agents whose dependencies are satisfied.
2. Give each agent this plan, the committed outputs of its dependencies, and its one step card.
3. Review the exit criteria, safety record, and diff before accepting that step.
4. Ask the user at every marked checkpoint.
5. Spawn a new agent for the next step only after the current output is accepted.

At most Steps 01 and 02 should run in parallel. Later implementation stages are intentionally sequential: guessing ahead of the captures would trade speed for risk.

Each agent must:

- inspect workspace and repository status before working;
- modify only the paths listed in its step;
- preserve unrelated work;
- label conclusions as confirmed, inferred, or unknown;
- record tool versions, commands, assumptions, and failures;
- run the listed validation;
- produce one focused, human-readable commit once a Git repository exists and the coordinator accepts the changes;
- stop at its checkpoint instead of broadening the task;
- avoid external comments, pushes, issues, or pull requests without approval.

## Global safety rules

- Do not use FIDO user presence as fingerprint verification.
- Treat physical `MI_01` as the known biometric interface. Always distinguish a Windows driver's relative interface number from the composite device's physical interface number.
- Do not send speculative commands through HID `MI_00`, detach its `usbhid` driver, or disrupt browser FIDO use. A successful Windows trace may prove that biometric code reads HID event reports; if so, only the exact evidenced behavior may be implemented after review.
- Do not pair, unpair, reset ownership, format storage, erase templates, update firmware, or invoke reset-service behavior without a separate user checkpoint.
- A “read-only command” still performs a USB write. The first vendor request requires explicit approval after offline replay tests pass.
- Stop after at most three unexpected stalls/timeouts. Do not fuzz the live device.
- Treat PCAPs, pairing material, cryptographic keys, templates, and biometric data as sensitive. Raw items stay in a private ignored directory; only redacted transaction descriptions and synthetic fixtures enter Git.
- Never log secrets, templates, fingerprint images, or full sensitive payloads.
- Preserve Windows interoperability until the user explicitly accepts otherwise.
- Validate `fprintd` before PAM. Do not enable fingerprint PAM automatically, and keep a working password-capable session and rollback path.
- Bazzite installation must be reversible and appropriate for an immutable OS.

## Proposed repository layout

The workspace is not currently a Git repository. Step 00 will decide and create the layout; no repository was initialized as part of producing this document.

```text
docs/
  architecture/
  captures/
  decisions/
  protocol/
  validation/
evidence/
  manifests/
tools/
prototype/
tests/fixtures/          # redacted or synthetic only
private/                 # always ignored
  captures/
  pairing-backups/
upstream/                # local research clones, not vendored by accident
VeriMarkDriver/          # proprietary supplied evidence; retention policy required
```

## Milestones

- **M0 — Preserved baseline:** evidence, provenance, privacy policy, and reproducible inventory exist.
- **M1 — Transport specified:** UMDF lifecycle and exact Kensington USB transport are documented.
- **M2 — Golden trace decoded:** working Windows initialization and verification exchanges are captured and correlated.
- **M3 — Safe Linux query:** a native Linux prototype completes one allowlisted non-mutating query.
- **M4 — Biometric proof:** standalone verification and enrollment correctly distinguish match and non-match.
- **M5 — Standard stack:** `libfprint` and `fprintd` pass end-to-end tests.
- **M6 — Ready to maintain:** Bazzite rollback, reliability, security, licensing, and upstream review pass.

---

## Step 00 — Repository and evidence safeguards

**Agent:** `repo_safeguards`

**Dependencies:** None

**Inputs:** Current workspace, `FINDINGS.md`, `PLAN.md`, supplied driver directory, terminal log, issue PCAP, and upstream clones.

**Work:** Establish repository hygiene and provenance before further artifacts are created. Confirm with the user whether to initialize a repository here or work in an existing remote/fork. Define exactly which proprietary and sensitive files remain local.

**May modify:** `.gitignore`, `evidence/`, `docs/architecture/workflow.md`, `vendor/README.md`, and repository metadata after approval.

**Deliverables:**

- Input manifest with path, size, SHA-256, provenance, and redistribution status.
- Ignore rules for raw captures, pairing backups, extracted secrets, generated disassembly, and local upstream clones.
- A short workflow/privacy agreement.
- Clean baseline or explicit record of pre-existing untracked files.

**Validation and exit:** Every supplied artifact is accounted for, nothing proprietary or sensitive is staged unintentionally, hashes reproduce, and original evidence is byte-identical.

**Safety:** Filesystem work only; no USB and no external publication.

**Checkpoint:** User approves repository location and evidence-retention policy.

## Step 01 — Reproducible Windows package inventory

**Agent:** `windows_inventory`

**Dependencies:** Step 00

**Inputs:** Supplied INF/CAT/PE files, terminal log, and current findings.

**Work:** Convert the static audit into reproducible tooling and structured output: PE machine type, versions, timestamps, hashes, signatures, imports, exports, PDB paths, INF bindings, services, registry configuration, COM registration, and binary roles.

**May modify:** `tools/pe_inventory.py`, `evidence/manifests/windows-driver.json`, `docs/architecture/windows-package.md`, and associated tests.

**Exit criteria:** A fresh run reproduces driver `6.0.9.1132`, binding to `047d:00f2&MI_01`, UMDF 1.11, CLSID `{96710705-B080-4B29-A3EC-B16935AE663A}`, the two main-driver exports, all three WinBio-adapter exports, and the documented binary roles. Two runs produce stable output.

**Safety:** Static analysis only; do not embed proprietary code or large string dumps in committed output.

## Step 02 — Upstream, issue, and license matrix

**Agent:** `upstream_matrix`

**Dependencies:** Step 00

**Inputs:** Current issue #51, `synaTudor`, `synaTudorMiS`, `synaptics-00da-linux`, `advan-workplus-ft9338-linux`, and current `libfprint`.

**Work:** Refresh commits, branches, PRs, supported IDs, architecture, reusable code, maintenance state, and licenses. Identify any work newer than the findings snapshot.

**May modify:** `docs/architecture/upstream-matrix.md` and `evidence/manifests/upstream-revisions.txt`.

**Exit criteria:** Every conclusion cites a commit and primary source path; issue comments/branches/PRs are checked; UMDF1, UMDF2, native-MiS, and raw-image approaches are clearly separated; reuse obligations are known.

**Safety:** Research only; no issue comments, forks, pushes, or PRs.

## Step 03 — UMDF1 COM lifecycle reconstruction

**Agent:** `umdf1_lifecycle`

**Dependencies:** Step 01

**Inputs:** `synaWudfBioUsb132.dll`, INF CLSID, matching official/archived UMDF1 interface definitions, and the preliminary vtable findings.

**Work:** Trace `DllGetClassObject`, class factory, created driver-entry object, `OnDeviceAdd`, related callback vtables, and required framework object interfaces. Resolve GUID names only when supported by authoritative headers.

**May modify:** `docs/architecture/umdf1-com-lifecycle.md` and small reproducible disassembly/annotation scripts under `tools/`.

**Exit criteria:** The CLSID path, standard class-factory methods, object creation, callback lifecycle, vtable addresses, and certainty of every GUID mapping are recorded. The report states the minimum credible scope of a UMDF1 host and exactly why an export-name patch is insufficient.

**Safety:** Static analysis only; do not begin implementing the host.

## Step 04 — Exact static USB transport reconstruction

**Agent:** `static_transport`

**Dependencies:** Steps 01 and 03

**Inputs:** Main DLL, USB descriptors, known pipe-selection logic, and WinUSB API definitions.

**Work:** Trace interface discovery, WinUSB initialization, endpoint classification, mode selection, endpoint-zero reads/writes, `0x83` interrupt reads, conditional HID opening, transfer chunking, timeouts, and error handling. Recover control setup fields where possible.

**May modify:** `docs/protocol/windows-transport-static.md` and supporting analysis scripts under `tools/`.

**Exit criteria:**

- The physical/relative interface distinction is explicit.
- Kensington's no-bulk mode and its exact read/write dispatch are proven.
- Recovered `bmRequestType`, `bRequest`, `wValue`, `wIndex`, length, and chunk rules cite call sites.
- HID capability is separated from proven Kensington runtime use.
- Unknown fields name the precise capture event needed to settle them.
- Two independent static views agree on critical call sites.

**Safety:** No USB access and no unlabelled analogy to a different sensor.

## Step 05 — Private-capture procedure and offline decoder

**Agent:** `capture_tooling`

**Dependencies:** Step 04

**Inputs:** Existing issue PCAP, USBPcap/usbmon formats, topology, and static transport table.

**Work:** Write exact Windows capture instructions and an offline decoder that selects the correct device across address changes and separates control, `0x83`, and HID traffic. Raw payload display is opt-in and off by default.

**May modify:** `docs/captures/windows-procedure.md`, `docs/captures/redaction-policy.md`, `tools/verimark_pcap.py`, and synthetic/redacted tests.

**Exit criteria:**

- The decoder correctly diagnoses the existing issue PCAP as interface-0 HID traffic with no biometric exchange.
- It emits timestamp, endpoint, direction, status, control setup fields, length, and payload hash.
- Synthetic fixtures cover control and interrupt transfers, timeout, cancellation, and address reuse.
- The guide correlates UI timestamps with USB transactions and explains secure capture storage.

**Safety:** Offline work only; no raw PCAP or sensitive payload committed.

## Step 06 — Golden non-destructive Windows traces

**Agent:** `windows_capture`

**Dependencies:** Step 05

**Inputs:** Windows 11 VM using the authoritative `6.0.9.1132` package, physical reader, USBPcap, and capture procedure.

**Work:** Collect separate traces for:

1. plug-in through idle initialization;
2. successful verification using an already enrolled finger;
3. deliberate non-match.

Record driver hash, device serial, VM state, UI start/result times, and whether the device was cold-plugged.

**May modify:** Private ignored capture paths, redacted manifests under `docs/captures/`, and private hash records. The agent must not commit raw captures.

**Exit criteria:** Traces include the biometric path rather than only endpoints `0x01`/`0x81`; initialization is complete; UI outcomes correlate to transactions; endpoint-zero and event traffic are preserved; decoder output is unambiguous.

**Safety:** No enrollment, deletion, reset, pairing, firmware, or FIDO test in this step.

**Checkpoint:** If a valid working trace cannot be captured, stop. Do not substitute guesses or Linux fuzzing.

## Step 07 — Trace correlation and protocol gap matrix

**Agent:** `protocol_correlation`

**Dependencies:** Steps 02, 04, and 06

**Inputs:** Sanitized golden traces, static transport findings, and native Tudor/TLS/BMKT code.

**Work:** Decode initialization, session/TLS transitions, request/response framing, BMKT verification results, and event delivery. Compare byte-for-byte with `synaTudorMiS` and separate transport gaps from protocol gaps.

**May modify:** `docs/protocol/transaction-catalog.md`, `docs/protocol/synatudormis-gap-matrix.md`, decoder extensions, and redacted/synthetic fixtures.

**Exit criteria:** Every observed transaction is classified or listed as unknown; match and non-match diverge at a documented sensor response; framing replays offline; state-changing commands and sensitive payloads are flagged; actual HID participation is settled.

**Safety:** Offline only; fixtures contain no real keys, pairing material, templates, or biometric payloads.

## Step 08 — Architecture decision

**Agent:** `architecture_decision`

**Dependencies:** Steps 03, 04, and 07

**Inputs:** UMDF1 scope, exact transport, native protocol gap matrix, and license matrix.

**Work:** Choose and document one path:

- **A:** host the UMDF1 Windows driver;
- **B:** native protocol by adapting `synaTudorMiS`;
- **C:** narrowly scoped hybrid for a proven opaque operation.

Path B is the current default. A different choice needs concrete evidence.

**May modify:** `docs/decisions/0001-verimark-implementation-path.md` only.

**Exit criteria:** The decision compares effort, security, licensing, testability, maintenance, and Windows interoperability; covers all capture-confirmed requirements; names fallback triggers; and leaves no unknown disguised as an assumption.

**Checkpoint:** User approves the implementation architecture before live-device code begins.

## Step 09 — Offline Kensington transport backend

**Agent:** `transport_backend`

**Dependencies:** Step 08, assuming native Path B

**Inputs:** Exact transport specification, capture-derived fixtures, and selected native Tudor codebase.

**Work:** Implement a mockable backend for biometric `MI_01`, endpoint-zero request/response transfers, and the capture-proven event source. Make physical interface selection explicit. Add an opcode/request allowlist and structured redacted logging.

**May modify:** `prototype/`, `tests/fixtures/`, and transport-specific documentation.

**Exit criteria:** Generated control setups match golden traces byte-for-byte; recorded responses and events replay; tests cover short packets, chunking, stalls, timeouts, cancellation, and disconnect; the API cannot accidentally map relative interface zero to physical `MI_00`; destructive operations are blocked.

**Safety:** Offline backend tests only. No live USB access.

## Step 10 — Read-only Linux topology/access probe

**Agent:** `linux_probe`

**Dependencies:** Step 09

**Inputs:** Physical reader, Linux descriptors, and mock-tested transport code.

**Work:** Discover the device and inspect descriptors, permissions, kernel bindings, and exclusive access to physical `MI_01`. It may claim and release `MI_01` but sends no vendor request.

**May modify:** `tools/verimark_probe.py`, a sanitized descriptor report, draft udev rules, and access/recovery notes.

**Exit criteria:** Probe reports the correct ID, both interfaces, and endpoint `0x83`; identifies `MI_00` as protected; claim/release does not detach `usbhid`; browser FIDO still works afterward; a simultaneous usbmon trace contains no vendor command.

**Safety:** No reset, `set_configuration`, `MI_00` detach, vendor control request, or service installation.

## Step 11 — First allowlisted non-mutating command

**Agent:** `first_live_query`

**Dependencies:** Steps 09 and 10

**Inputs:** Capture-confirmed version/status request, physical reader, offline-tested backend, and recovery procedure.

**Work:** Send exactly one allowlisted information query, capture it with usbmon, and compare it with Windows.

**May modify:** A sanitized result report, one synthetic/redacted regression fixture, and narrowly required transport corrections.

**Exit criteria:** The command completes repeatedly after cold reconnect; response framing and decoded values agree with Windows; no unexpected kernel error remains; Windows still recognizes the device afterward; logs prove that no pairing/template/reset/firmware request was sent.

**Safety:** Explicit user approval immediately before execution. Maximum three attempts; stop on the first endpoint mismatch and after repeated stalls/timeouts.

**Checkpoint:** User reviews the exact transfer and result before session initialization is attempted.

## Step 12 — TLS/session and pairing boundary

**Agent:** `session_pairing`

**Dependencies:** Step 11

**Inputs:** Golden initialization trace, native Tudor TLS implementation, and Windows crypto/pairing findings.

**Work:** Implement and test session establishment. Determine whether existing pairing is required, reusable, exportable, or replaceable. Design secure local key storage and a Windows recovery path. Enumerate every state-changing command.

**May modify:** Session code, offline crypto tests/vectors, `docs/protocol/pairing-state.md`, and recovery documentation.

**Exit criteria:** Session exchange matches the trace; offline crypto vectors pass; secrets are never logged and have a restrictive storage design; pairing necessity is demonstrated; a backup/recovery plan exists.

**Safety:** This step ends before changing pairing or ownership state.

**Checkpoint:** A separate user decision is required before pair, unpair, ownership replacement, or importing sensitive host material. The prompt must explain possible Windows Hello/template loss.

## Step 13 — Standalone verification and enrollment proof

**Agent:** `biometric_poc`

**Dependencies:** Step 12 and any separately approved pairing action

**Inputs:** Working session, BMKT mapping, designated test finger/slot, and private recovery record.

**Work:** First implement verification of existing or designated test state, including deliberate non-match and cancellation. Then, after a distinct enrollment checkpoint, implement enrollment and project-owned cleanup.

**May modify:** `prototype/verimark_cli`, state-machine tests, and sanitized validation logs.

**Exit criteria:**

- Enrolled/designated finger repeatedly succeeds.
- A deliberate non-match is rejected.
- Cancellation, disconnect, and cold reconnect recover.
- Enrollment completes with the expected number/state of samples.
- Cleanup can identify and delete only the project-created template.
- Windows interoperability is rechecked.

**Safety:** Never enumerate, overwrite, or delete unrelated templates. Stop if template identity/ownership is ambiguous.

**Checkpoints:** User approval before enrollment and again before any cleanup deletion.

## Step 14 — `libfprint` driver integration

**Agent:** `libfprint_driver`

**Dependencies:** Step 13

**Inputs:** Current upstream `libfprint`, standalone working state machines, mock backend, and license matrix.

**Work:** Port the transport and operations into an asynchronous `libfprint` driver with correct cancellation, timeout, removal, reconnect, and error mapping.

**May modify:** A dedicated `libfprint` fork/worktree, its tests, udev metadata, and device documentation. Do not edit the local upstream reference clone directly.

**Exit criteria:** Build and relevant suites pass; discovery, enroll, verify, cancellation, and removal work; the deliberate non-match remains failure; no synchronous blocking occurs in event callbacks; logs contain no secrets or biometric data; existing driver tests do not regress.

**Safety:** Add only verified USB IDs and retain normal `libfprint` enrollment semantics for state changes.

## Step 15 — `fprintd` and Bazzite validation

**Agent:** `bazzite_integration`

**Dependencies:** Step 14

**Inputs:** Built driver, current `fprintd`, Bazzite development environment, physical reader, and rollback instructions.

**Work:** Validate discovery, enroll, verify, list/delete of the project test enrollment, service restart, USB reconnect, user separation, and a reversible immutable-OS installation/package route.

**May modify:** `docs/validation/fprintd-bazzite.md`, packaging/build files in an approved location, and test logs.

**Exit criteria:** `fprintd-enroll` and `fprintd-verify` behave correctly for match and non-match; restart/reconnect recover; users remain isolated; rollback restores original packages; password authentication remains available.

**Safety:** Validate `fprintd` before PAM. No automatic PAM, SDDM, sudo, polkit, or lock-screen changes.

**Checkpoint:** User explicitly opts into a reversible PAM test while keeping an open password-capable session.

## Step 16 — Reliability, security, and upstream readiness

**Agent:** `release_audit`

**Dependencies:** Step 15

**Inputs:** Working implementation and all safety, license, recovery, and compatibility records.

**Work:** Exercise repeated operations, cancel paths, malformed/short responses, suspend/resume, disconnect/reconnect, service restarts, and Windows interoperability. Audit secrets, logging, proprietary artifacts, licenses, and commit structure. Prepare but do not publish an upstream submission.

**May modify:** `docs/validation/reliability-matrix.md`, `docs/validation/security-review.md`, final tests/fixes, commit series, and a draft upstream description.

**Exit criteria:** Agreed reliability threshold passes; no operation wedges the device; repository history contains no prohibited material; recovery is tested; every implementation commit builds/tests independently; known limitations are explicit; submission evidence is reproducible and privacy-safe.

**Safety:** No push, issue comment, or PR until the user approves both the final diff and message.

---

## Dependency map

```text
00
├── 01 ── 03 ── 04 ── 05 ── 06 ── 07 ── 08
└── 02 ───────────────────────────────┘        │
                                               09 ── 10 ── 11 ── 12 ── 13 ── 14 ── 15 ── 16
```

Steps 01 and 02 are the only planned parallel pair. A fresh dedicated agent owns each numbered box.

## Mandatory human checkpoints

- Step 00: repository and evidence-retention policy.
- Step 06: stop if a successful Windows biometric trace is unavailable.
- Step 08: implementation architecture choice.
- Step 11: first vendor request.
- Step 12: any pairing/ownership change or sensitive-material import.
- Step 13: enrollment and later template deletion.
- Step 15: PAM integration.
- Step 16: external publication or upstream PR.

## Definition of done

The work is complete only when:

- `047d:00f2` is discovered through `libfprint`.
- `fprintd-enroll` completes.
- `fprintd-verify` reliably accepts an enrolled finger and rejects a non-match.
- Any use of `MI_00` is absent or limited to capture-proven biometric event behavior; it is never confused with FIDO identity verification.
- Cancellation, disconnect, reconnect, service restart, and suspend/resume recover cleanly.
- Pairing and templates are handled without unexplained data loss or secret leakage.
- Bazzite installation and rollback are documented and tested.
- Password authentication remains available.
- Tests, licensing, security documentation, and clean upstream-ready commits are present.
