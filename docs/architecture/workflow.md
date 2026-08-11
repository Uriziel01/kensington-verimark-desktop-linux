# VeriMark investigation workflow and privacy agreement

This workspace separates three classes of material:

* public source, documentation, synthetic fixtures, and redacted transaction
  descriptions may be committed;
* the supplied Windows package is proprietary and remains local;
* raw USB captures, pairing material, keys, templates, fingerprint images,
  serial numbers, and other device-specific data remain in ignored private
  storage.

Static analysis and offline replay may run without a device. No tool in this
repository may send a vendor request merely by decoding a capture. Live USB
work follows the checkpoints in `PLAN.md`: descriptor inspection first, then a
capture-confirmed and explicitly approved read-only request, with a maximum of
three unexpected failures.

The physical biometric interface is `MI_01`; the composite device's `MI_00`
interface is FIDO/HID and must not be treated as fingerprint verification.
Relative interface numbers supplied by a Windows driver or a compatibility
layer must be translated explicitly before any future transport code is
allowed to open an interface.

The current repository is an evidence workspace rather than a completed
`libfprint` fork. The working Windows captures now confirm the endpoint-zero
setup families, eight-byte command padding, TLS handshake framing, selected
cipher suite, and seven-byte `0x83` event transfers. Encrypted Windows BMKT
plaintext and the driver's conditional HID branch remain unresolved. The
explicitly approved replacement Linux pairing and subsequent establish/close
TLS smoke test both succeeded under private capture, while `MI_00` remained
kernel-owned. A standalone verification-only state machine is offline-tested;
its first capture exposed and safely recovered from an unsupported optional
quality opcode, which is now omitted. The user then approved one persistent
Linux test enrollment; its bounded,
non-deleting state machine completed successfully under private live capture,
creating one Linux-owned test template while preserving `MI_00`. That finger
then produced a captured positive identify result whose encrypted response
shape matches Windows. A captured different-finger attempt produced the
distinct non-match shape, completing biometric discrimination. A captured
Ctrl-C while waiting for a fingerprint then proved bounded event/frame/TLS
cleanup without an identify command. Finally, a successful match after a
five-second physical reconnect proved that pairing, template, interface, and
TLS state all recover. The standalone proof is complete; integration into an
asynchronous `libfprint` driver is underway. The isolated driver builds and
passes its relevant tests, and its first captured native open/list run accepted
the imported pairing, enumerated one print without exposing its identifier,
and closed cleanly without touching `MI_00` or changing storage.
