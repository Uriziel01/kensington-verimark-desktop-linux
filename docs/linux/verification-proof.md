# Standalone existing-template verification

## Scope

`tools/verimark_verify.py` performs one fingerprint verification against the
reader's existing template database. It reports only `match` or `nonmatch`.
It never prints or stores the fingerprint image, template/user identifiers,
the match score, or decrypted protocol payloads.

This path cannot enroll. Its encrypted application-command allowlist contains
only:

* frame acquire (`0x80`) and finish (`0x81`);
* event configure (`0x86`) and read (`0x87`);
* identify (`0x99`).

Pairing, ownership, enrollment (`0x96`), database/storage changes, deletion,
formatting, reset, firmware operations, USB configuration, kernel-driver
detach, and `MI_00` access are rejected. The event configuration and active
frame are cleared on success, error, timeout, or Ctrl-C before TLS is closed.

## Offline validation

The no-USB dry run is:

```text
python3 tools/verimark_verify.py
```

The state machine has synthetic tests for match, non-match, pending-event
draining, timeout, cleanup after an error, redacted output, and rejection of
every opcode outside the five-command allowlist. The full Python
suite, C transport/session/crypto tests, and pairing/TLS evidence manifest
must pass before a live attempt.

## Live match procedure

Confirm the reader remains on USB bus 1 with `python3 tools/verimark_probe.py`.
If it moved, use the corresponding `usbmonN` interface below.

In terminal A:

```text
sudo modprobe usbmon
sudo tcpdump -i usbmon1 -w /tmp/verimark-linux-verify-match-attempt2.pcap
```

Leave tcpdump running. In terminal B, from the project root:

```text
sudo python3 tools/verimark_verify.py \
  --execute-verification \
  --expect match \
  --approval-token VERIFY_EXISTING_TEMPLATE_ONCE \
  --capture-file /tmp/verimark-linux-verify-match-attempt2.pcap
```

If `sudo` first asks for a FIDO touch, satisfy that prompt normally. That is
kernel-owned `MI_00` user presence and is separate from fingerprint matching.
Touch an already enrolled finger only after the tool prints:

```text
Now touch the fingerprint reader once.
```

After the command exits, stop tcpdump with Ctrl-C. Do not automatically rerun
an error. Preserve the JSON and private capture for review.

The expected report has `success: true`, `actual_result: "match"`,
`session_established: true`,
`final_remote_tls_established: false`, `pair_attempts: 0`,
`enrollment_attempts: 0`, and `hid_kernel_active_after: 1`.

## Recorded first attempt and firmware difference

The first approved match attempt on 2026-08-11 captured the fingerprint and
completed event/frame cleanup, but firmware `10.1.3235317` rejected the
upstream proof-of-concept's optional image-quality command (`0x9d`) with
`0x0401`, `VCS_RESULT_SENSOR_BAD_CMD`. Identify was therefore never sent.

TLS still closed cleanly, `MI_00` remained kernel-owned, and there was no
pairing, enrollment, reset, configuration, detach, template, ownership,
storage, or firmware operation. The private mode-`0600` capture is
`captures/verimark-linux-verify-match-attempt1.pcap`, size 472674, SHA-256
`2d6308e4eaa6d2a4bbdf30d1057dab2b9909645a051bf57bf243bc4312f70386`.
Its eleven command/response pairs have valid endpoint-zero padding, two
successful seven-byte `0x83` events, three bounded one-second interrupt
timeouts, a normal TLS handshake, and an authenticated close alert.

Because image quality is advisory and this firmware does not implement that
opcode, the revised tool removes `0x9d` from both the flow and live allowlist.
The sensor's identify operation remains responsible for accepting or
rejecting the captured fingerprint.

The second approved attempt then reached `IDENTIFY` (`0x99`) and returned a
sensor-side non-match even though the user presented a finger enrolled under
the previous Windows state. The flow received both expected fingerprint
events, completed frame/event cleanup without error, closed TLS, and retained
kernel ownership of `MI_00`. No pairing, enrollment, reset, configuration,
detach, template write/delete, ownership, storage, or firmware operation ran.

The private mode-`0600` capture is
`captures/verimark-linux-verify-match-attempt2.pcap`, size 221564, SHA-256
`3ea9ce39cd682597b1c050b0ffb856d27b859e6a2a1327ee40978faf4dee28bb`.
It contains eleven correctly framed command/response pairs: two TLS handshake,
eight encrypted application, and one authenticated close-alert exchange. Two
bounded interrupt timeouts precede two successful seven-byte `0x83` events.

This proves native capture, identify, non-match rejection, and cleanup. It
does not prove whether the prior template was removed, became inaccessible
under the replacement pairing, or simply did not match this sample. A positive
proof now requires one separately approved Linux test enrollment; enumerating
unrelated existing templates is intentionally avoided.

After that Linux enrollment completed, verification of the newly enrolled
finger succeeded. The tool reported `actual_result: "match"`, one `IDENTIFY`,
no cleanup errors, final TLS inactive, `MI_00` kernel-owned, and no pairing,
enrollment, reset, configuration, detach, or identifier/payload logging.

The private mode-`0600` capture is
`captures/verimark-linux-verify-enrolled-match.pcap`, size 170587, SHA-256
`a7cfb4d6bcbfc41d46aa1d73c1ba3a90e826846b8020a972b7f584a98cc46e21`.
Its eleven correctly framed pairs comprise two TLS handshake, eight encrypted
application, and one authenticated close-alert exchange. Both expected
seven-byte `0x83` events succeeded after two bounded timeouts. The encrypted
identify response is 206 bytes, matching the response length correlated with
the successful Windows verification capture; the earlier native non-match
response was 31 bytes.

That deliberate different-finger capture subsequently returned
`actual_result: "nonmatch"` and `success: true`. It used the same bounded
application-command sequence as the positive proof, had no cleanup errors,
closed TLS, and preserved kernel ownership of `MI_00`.

The private mode-`0600` capture is
`captures/verimark-linux-verify-deliberate-nonmatch.pcap`, size 147402,
SHA-256
`28335ba9837d76eb84b2b48d358b576f5e27b8e415b6063f6ce70d7787d5f367`.
Its eleven command/response pairs pass all framing checks. Both expected
seven-byte `0x83` events succeeded after one bounded timeout, with no unknown
USB records. Its encrypted identify response is 31 bytes, sharply distinct
from the enrolled finger's 206-byte response.

Together these captures prove genuine sensor-side fingerprint discrimination:
the same Linux-enrolled finger succeeds and a different finger fails. FIDO
touch presence on `MI_00` is not used as biometric identity.

All captures contain device-specific encrypted biometric traffic. Keep them
mode `0600` in ignored private storage.
