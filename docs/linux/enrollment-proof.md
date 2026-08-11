# One Linux-owned test enrollment

## Approval and scope

On 2026-08-11 the user explicitly approved creating one persistent Linux test
enrollment with the same finger used for verification. The user also allowed
enumeration, overwrite, or deletion of existing templates if needed.

`tools/verimark_enroll.py` deliberately starts with the smaller operation: it
does not enumerate, overwrite, or delete anything. It creates exactly one new
template and records only that template's private identifiers for later
verification and targeted cleanup. Database/storage formatting, pairing,
ownership, USB reset/configuration, kernel-driver detach, `MI_00`, firmware,
and bootloader operations remain unavailable.

## Bounded state machine

Dry-run is the default:

```text
python3 tools/verimark_enroll.py
```

The live allowlist contains only enrollment-shaped frame acquire (`0x80`),
frame finish (`0x81`), event configure/read (`0x86`/`0x87`), and enrollment
(`0x96`) subcommands start, add-image, commit, and finish. Every command's full
shape is validated before TLS wrapping and USB submission.

The reader normally needs ten accepted samples. The tool permits at most 20
capture attempts so poor or redundant samples cannot create an unbounded
loop. Every sample requires a finger-up event followed by finger-down and
frame-ready events. Timeout, error, cancellation, or disconnect triggers
bounded event/frame cleanup and one enrollment-finish attempt.

Only after the sensor reports 100 percent progress does the tool prepare and
send one commit. The sensor-generated template ID and private Linux label are
never printed. Immediately before commit they are written to
`/var/lib/fprint/verimark/047d-00f2/enrollment.pending`, mode `0600`. After a
successful commit and finish this becomes `enrollment.json`, also mode `0600`.
An existing complete or pending record blocks another enrollment so an
ambiguous template is never silently created.

Offline tests cover successful commit, rejected samples, the 20-attempt bound,
event-error cleanup, one-shot finish behavior, pending-record recovery,
private file modes, payload redaction, malformed enrollment commands, and
validation at the TLS facade. The full Python and C prototype suites pass.

## Live procedure

The reader is currently on bus 1. In terminal A:

```text
sudo modprobe usbmon
sudo tcpdump -i usbmon1 -w /tmp/verimark-linux-enrollment.pcap
```

Leave tcpdump running. In terminal B, from the project root:

```text
sudo python3 tools/verimark_enroll.py \
  --execute-enrollment \
  --accept-template-write \
  --approval-token CREATE_ONE_LINUX_TEST_ENROLLMENT \
  --capture-file /tmp/verimark-linux-enrollment.pcap
```

If sudo first asks for a FIDO touch, satisfy it normally; that is separate
`MI_00` user presence. Then follow each enrollment message exactly: remove the
finger when asked to lift it and touch the same finger when asked. Slightly
vary its position between accepted samples.

After the command exits, stop tcpdump with Ctrl-C. Do not rerun automatically
after an error. Preserve the JSON and capture. If `enrollment.pending` is
reported or a commit may have run, recovery review is required before another
enrollment.

The expected successful result reports `template_persisted: true`, one commit
and one finish attempt, `final_progress: 100`, `enrollment_file_mode: "0600"`,
final remote TLS inactive, `pair_attempts: 0`, and `hid_kernel_active_after: 1`.
The next operation is a separate captured positive match with
`tools/verimark_verify.py`, followed by a deliberate non-match.

## Recorded result

The approved enrollment succeeded on 2026-08-11. Ten capture attempts produced
seven accepted samples and three redacted rejections; sensor progress reached
100 percent. Exactly one commit and one finish succeeded. The private template
reference was stored in root-owned
`/var/lib/fprint/verimark/047d-00f2/enrollment.json`, mode `0600`. No template
identifier, user identifier, biometric payload, or exact quality value was
logged.

The result also confirms final TLS inactive, `MI_00` kernel-owned,
`pair_attempts: 0`, and no enumeration, deletion, format, reset,
configuration, or driver detach. The private mode-`0600` capture is
`captures/verimark-linux-enrollment.pcap`, size 416371, SHA-256
`bece4fb8308bf223c7ae25553096533039623b2a9229c510a32cce1cf70a342e`.

Offline audit finds 106 matching endpoint-zero command/response pairs: two TLS
handshake exchanges, 103 encrypted application exchanges, and one
authenticated close-alert exchange. All request padding is zero, every
`wValue` matches logical length modulo eight, and all wire lengths are
eight-byte aligned. Endpoint `0x83` has 30 successful seven-byte event
completions and five bounded timeout completions. There are no unknown USB
records. This completes the persistent enrollment portion of Step 13.
