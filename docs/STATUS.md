# Current implementation status

Implemented offline foundations from `PLAN.md` and `FINDINGS.md`:

* evidence-retention rules, provenance manifest, and hash verification;
* deterministic PE/INF inventory for the supplied `6.0.9.1132` package;
* static package, upstream, and Kensington transport reports;
* a standard-library usbmon/PCAP and USBPcap/pcapng decoder with control
  correlation, USB identity discovery, status decoding, redacted transaction
  records, and synthetic tests;
* a private Windows capture procedure that preserves the live-device
  checkpoints.

The supplied issue capture is reproducibly classified as interface-0 HID
traffic with no biometric exchange: it has no endpoint `0x83` traffic and no
vendor-control transaction for `047d:00f2`. The working traces now confirm the
Kensington endpoint-zero setup fields, event framing, command padding, Tudor
TLS handshake wrapper, direct established-session records, and selected
`0xc02e` cipher suite. Encrypted BMKT plaintext remains unavailable without
the paired host key. The new traces' `0x81` records contain no captured HID
payload, so they do not establish a biometric role for `MI_00`.

Steps 06 and 07 now have sufficient offline evidence for a provisional
transport/gap report. The user accepted the native Path B architecture at
Step 08. Step 09 now has a dependency-free C transport boundary with a mock
I/O callback, exact capture-derived setup allowlists, redacted replay
fixtures, state-changing-operation blocks, and tests for short packets,
chunking, stalls, timeouts, cancellation, and disconnect.

The Step 10 Linux probe confirmed the expected two-interface topology and
successfully claimed/released only physical `MI_01`; `MI_00` remained owned by
`usbhid`. No vendor request, reset, configuration change, or driver detach was
performed, and the user confirmed browser FIDO operation afterward.

Step 11 is complete. After explicit approval and with tcpdump running as root,
one `0xc0/0x14`, `wLength=2` status read was sent on `MI_01`. It succeeded on
the first attempt, matched the two Windows verification responses by length
and SHA-256, and was captured by usbmon. The capture's only vendor request was
that approved pair; `MI_00` remained kernel-owned. No session establishment,
pairing, enrollment, reset, template, firmware, or ownership request has been
sent from Linux.

Step 12 reached its safety checkpoint. The offline session builder exactly
reproduces all observed `0x16` padding/setup shapes, validates TLS 1.2 records,
and refuses automatic pairing, unsafe key storage, or mismatched host/device
session state. OpenSSL AES-256-GCM known-answer tests pass. The approved Linux
status response means the sensor's remote TLS session is active while Linux
has no corresponding host session or pairing key, so no live handshake or
force-close was attempted.

The user then explicitly selected Option B and accepted possible loss of
Windows verification and stored fingerprints. The one-shot pairing succeeded:
the stale Windows TLS session was cleared, one `PAIR` returned status zero,
the certificate-validated root-owned mode-`0600` bundle was saved, final TLS
state was inactive, and `MI_00` remained owned by `usbhid`. Offline audit of
the private capture confirms the bounded transfer sequence and no extra vendor
operation. See `docs/linux/new-linux-pairing.md`.

The TLS smoke tool then established and cleanly closed an authenticated session
using the new pairing. Its ten capture-confirmed transfers match the Tudor
handshake and close sequence, final sensor TLS state is inactive, no plaintext
application or state-changing command was sent, and FIDO remained usable on
`MI_00` during the run. This completes Step 12's live session proof; see
`docs/linux/tls-smoke.md`.

Step 13 now has an offline-tested standalone verification path. It opens only
`MI_01`, establishes the saved TLS pairing, allowlists five transient
capture/event/identify opcodes, and reports only match/non-match. Match,
non-match, pending-event, timeout, cleanup, and full opcode-denial tests pass.
The first captured attempt safely exposed one Kensington firmware difference:
optional image metrics (`0x9d`) returns `0x0401` and is now omitted. The second
attempt completed capture and `IDENTIFY`, but the sensor rejected the finger
that had been enrolled under the prior Windows state. Both attempts cleaned up
fully, and the latter proves native non-match behavior. The later explicitly
approved Linux enrollment supplied the positive-match test state. See
`docs/linux/verification-proof.md`.

The user has now explicitly approved one Linux test enrollment and authorized
template enumeration/deletion if needed. The new bounded enrollment tool does
not use that broader deletion permission yet: it allows one start, up to 20
capture attempts for the expected ten accepted samples, one commit, and one
finish. It stores only the project-created template reference in a private
mode-`0600` recovery record and rejects every database, deletion, format,
reset, pairing, ownership, firmware, or `MI_00` command. Offline enrollment,
failure-cleanup, storage, redaction, and command-shape tests pass. The first
captured live enrollment then succeeded: seven accepted samples reached 100
percent, one template commit and finish completed, the private mode-`0600`
recovery record was finalized, TLS closed, and `MI_00` remained kernel-owned.
The capture's 106 command/response pairs and 30 successful biometric events
pass offline framing audit. Verification of that newly enrolled finger then
succeeded. Its 206-byte encrypted identify response matches the Windows
positive-response length and differs from the earlier 31-byte native
non-match; all framing and cleanup checks pass. A deliberate different-finger
non-match then succeeded as a negative test, again producing a 31-byte
encrypted identify response with clean TLS/USB recovery. Step 13 now has
sensor-side enrollment, positive match, and deliberate non-match proof.
The controlled Ctrl-C test also passed while waiting for a fingerprint: no
event-read or identify command ran, all pending interrupt waits were cancelled,
event/frame cleanup completed, TLS closed, and `MI_00` remained kernel-owned.
After a five-second physical unplug, the reader returned with `MI_00` on
`usbhid` and `MI_01` unbound. A fresh enrolled-finger verification reused the
saved pairing and sensor template, returned match, passed capture framing
audit, and cleaned up normally. Step 13 is complete; libfprint integration is
next. See `docs/linux/enrollment-proof.md`, `docs/linux/verification-proof.md`,
and `docs/linux/recovery-tests.md`.

Step 14 is complete. An isolated `libfprint` worktree contains
the Kensington endpoint-zero transport, `047d:00f2` registration, interface-1
claiming without USB reset, persistent pairing import, all-template identify,
asynchronous cancellation cleanup, and redacted diagnostics. The build and
relevant suite pass with no failures. The first private live smoke test
successfully imported the existing pairing and opened the reader through
native libfprint. Storage listing, enrolled-finger match, deliberate
non-match, same-session cancellation/recovery, and physical-removal handling
all passed with private capture evidence. The removal test exposed and fixed a
smoke-runner-only missing close call. After reconnect, interface ownership was
correct and a fresh native process reused the pairing and template for another
successful match with clean TLS closure. The explicitly write-gated native
libfprint enrollment then accepted seven samples and committed a second sensor
template without deleting or formatting existing storage. Kensington now
reports the capture-confirmed seven enrollment stages, and inherited
fixed-width user-ID copying was hardened before the write. A selected-print
verification then matched that new right-little-finger template while two
prints were stored. Step 14 is complete and no further private smoke tests are
required.

The reversible fprintd integration is now installed on the Bazzite host. The
packaged `fprintd` loaded the custom library from `/opt`, discovered the reader
as `/net/reactivated/Fprint/Device/0`, and completed a standard
right-index-finger enrollment after seven accepted stages and one retry. This
associates a working sensor print with the local Linux user through the normal
fprintd storage path. No RPM, rpm-ostree deployment, PAM, login, sudo, polkit,
lock-screen, or SDDM setting was changed. See
`docs/linux/libfprint-validation.md` and
`docs/validation/fprintd-bazzite.md`.
