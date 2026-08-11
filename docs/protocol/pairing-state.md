# TLS/session and pairing boundary

## Result

The Kensington endpoint-zero framing is now sufficiently understood for an
offline session adapter. The supplied Windows initialization trace uses the
same Tudor TLS handshake structure and the same selected cipher suite as the
native `synaTudorMiS` implementation. Linux cannot yet establish that session,
however, because it has no host certificate/private-key material matching the
sensor's existing Windows pairing.

No Linux session, pair, unpair, ownership, template, storage, firmware, or
reset request was sent while reaching this conclusion.

## Capture-confirmed framing

Regenerate the redacted analysis with:

```text
python3 tools/verimark_session_report.py --usb-id 047d:00f2 \
  captures/verimark-init.pcapng \
  captures/verimark-match.pcapng \
  captures/verimark-nomatch.pcapng
```

Across all 68 captured `0x40/0x16` writes:

* the USB data-stage length is a multiple of eight;
* the logical message is followed only by zero padding;
* `wValue` equals the logical message length modulo eight;
* a zero remainder is represented by `wValue=0`.

The initialization trace contains nine plaintext command frames, two
handshake frames prefixed by Tudor command `0x44,0,0,0`, and eleven direct TLS
record streams. Both verification traces contain direct TLS application-data
records only. Responses on `0xc0/0x17` are not padded and may be shorter than
the requested `wLength`.

The handshake exchange is:

| Direction | Logical form | Logical / wire length | Control setup consequence |
| --- | --- | ---: | --- |
| Host to sensor | `TLS_DATA` prefix + 80-byte ClientHello record | 84 / 88 | `wValue=4`, `wLength=88` |
| Sensor to host | Server handshake record | 66 / 66 | IN request has `wLength=256`; completion is short |
| Host to sensor | `TLS_DATA` prefix + certificate/key-exchange flight | 616 / 616 | `wValue=0`, `wLength=616` |
| Sensor to host | ChangeCipherSpec + encrypted Finished | 51 / 51 | IN request has `wLength=256`; completion is short |
| Both directions | Direct encrypted application-data records | variable | no `TLS_DATA` prefix after establishment |

The redacted parser identifies the plaintext flight as ClientHello;
ServerHello, CertificateRequest, ServerHelloDone; then Certificate,
ClientKeyExchange, CertificateVerify, ChangeCipherSpec, and encrypted Finished.
It deliberately does not inspect encrypted record bodies.

## Dialect comparison with `synaTudorMiS`

The outer records are TLS 1.2 (`0x0303`). The Windows ClientHello has a
seven-byte session ID and offers six suites; the sensor selects `0xc02e`, the
single suite implemented by the native C TLS code. Compression is zero. The
sensor's inner ServerHello version is the device-specific value `0x0383`; the
upstream parser reads but does not reject that field.

This establishes protocol-family and cipher compatibility. It does not prove
that a newly generated Linux ClientHello will be accepted by this paired
sensor: Windows offers more suites and Linux still lacks the matching pairing
key. A live handshake remains gated.

## Why pairing material is required

The captured client flight contains Certificate and CertificateVerify
messages. Completing CertificateVerify requires the private key corresponding
to the host certificate already accepted by the sensor. A USB trace contains
the public handshake transcript, not that private key.

The supplied Windows driver contains the registry path
`Software\Synaptics\PairingData` and imports `CryptProtectData` and
`CryptUnprotectData`, consistent with locally protected pairing persistence.
Static evidence does not yet settle the registry hive, DPAPI scope, value
format, or whether the working VM can export a portable form. Therefore:

* existing pairing is potentially reusable only after a separately approved,
  private Windows export/decryption experiment;
* replacement pairing is available in the Tudor protocol but can invalidate
  Windows interoperability and possibly require fingerprint re-enrollment;
* missing material must never fall through to the upstream driver's automatic
  pair state.

The approved Linux status read matches the active-session value from both
Windows verification traces. The initialization trace contains the inactive
value immediately before its handshake. The current safe state is consequently
“host absent, sensor session active,” which requires recovery rather than an
automatic force-close.

## Fail-closed implementation

`prototype/kensington_session.c` contains no USB backend. It:

* validates complete TLS 1.2 record boundaries without exposing contents;
* builds the exact padded `0x40/0x16` setup and data stage offline;
* adds `0x44,0,0,0` only for pre-establishment TLS handshake flights;
* sends established TLS record streams without that prefix;
* returns `pairing-required`, `insecure-storage`, or `recovery-required`
  instead of pairing, closing a remote-only session, or accepting plaintext
  key storage.

The existing live transport mode still rejects `0x16/0x17`; this new builder
cannot submit its output.

## State-changing command inventory

Unknown commands are treated as state-changing until proven otherwise. The
following known operations in the reused Tudor command set are blocked at the
transport boundary:

| Category | Commands / operations |
| --- | --- |
| Security and ownership | `PROVISION` (`0x0e`), `RESET_OWNERSHIP` (`0x10`), `TAKE_OWNERSHIP_EX2` (`0x4f`), `PAIR` (`0x93`), unpair/disable-pairing |
| Persistent storage and database | storage format (`0x3f`), storage write (`0x41`), object create (`0x47`), DB2 write/delete/cleanup/format (`0xa2`–`0xa5`) |
| Templates | enroll (`0x96`), template/user deletion, full-database deletion |
| Memory, boot, and firmware | `POKE` (`0x08`), bootloader patch (`0x7d`), reset SBL (`0xaa`), firmware update, device reset (`0x05`) |
| Configuration with sensor effects | LED/configuration (`0x39`), idle timeout (`0x57`), frame acquire/finish (`0x80`/`0x81`), event configuration (`0x86`), frame stream (`0x8b`), BMKT security-level changes |
| Session state | TLS handshake/close through `TLS_DATA` (`0x44`) and the capture-specific `0x19`/`0x1a`/`0x1b` controls |

Read-only names are not a live allowlist. Step 11 enabled only the exact
two-byte `0xc0/0x14` status read. The later replacement-pairing approval was
implemented as a separate single-purpose tool and did not expand the generic
transport allowlist.

## Secure Linux storage design

The upstream proof-of-concept serializes an unencrypted PEM private key and
uses a generic file write. The Kensington integration must instead require:

* a root-owned device-specific directory below `/var/lib/fprint`, mode `0700`;
* a regular, non-symlink key file created with mode `0600`, restrictive umask,
  and atomic write/fsync/rename semantics;
* certificate/key consistency and sensor-identity validation before use;
* no private key, certificate body, TLS plaintext, or biometric payload in
  debug logs, crashes, fixtures, or support bundles;
* explicit zeroization of temporary plaintext buffers where practical;
* an encrypted or TPM-sealed envelope before production deployment, with the
  decryption key unavailable to ordinary users.

Permissions alone are acceptable for an isolated prototype only after an
explicit decision; they are not the production design.

## Checkpoint result

The user selected replacement pairing (Option B) and explicitly accepted the
Windows interoperability/template risk. `tools/verimark_pair.py` implements a
single-purpose, one-attempt path with pinned signing-key hashes, secure pending
key persistence, returned-certificate validation, and fail-closed recovery.
Its live path required all approval flags and an active private usbmon capture.
See `docs/linux/new-linux-pairing.md`.

The approved run subsequently completed with one successful `PAIR`, validated
and stored certificates, inactive final TLS state, and `MI_00` still
kernel-owned. The private capture's nine vendor transfers match the tool's
bounded sequence. The subsequent TLS smoke also succeeded and cleanly closed
after ten capture-confirmed transfers, completing Step 12 without a biometric
application command. See `docs/linux/tls-smoke.md`.

The first native `IDENTIFY` attempt under this replacement pairing returned
non-match for a finger the user described as enrolled under the previous
Windows state. This does not distinguish template removal from pairing-scoped
inaccessibility or an ordinary sample mismatch, and the implementation will
not enumerate unrelated templates to guess. A positive proof therefore needs
a new, explicitly approved Linux test enrollment.

That Linux test enrollment subsequently completed with one successful commit
and a root-only local recovery record. The native pairing therefore supports
persistent template creation. The committed finger then matched in a separate
captured native verification, proving that the new pairing supports template
use for authentication. A deliberate different-finger test subsequently
returned non-match with the same clean session recovery, completing
positive/negative proof under the Linux pairing.
