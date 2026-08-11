# First Linux read-only query

Date: 2026-08-11

The user explicitly approved one read-only request while a private usbmon
capture was active. The one-shot tool submitted exactly:

| Field | Value |
| --- | --- |
| USB identity | `047d:00f2` |
| Physical interface claimed | 1 / `MI_01` |
| `bmRequestType` | `0xc0` (device-to-host, vendor, device recipient) |
| `bRequest` | `0x14` |
| `wValue` | `0x0000` |
| `wIndex` | `0x0000` |
| `wLength` | 2 |
| Timeout | 2000 ms |
| Attempts | 1 |

The transfer completed successfully with two response bytes. The redacted
response SHA-256 is
`47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254`.
That length and hash exactly match the corresponding request in both working
Windows verification captures. The Windows initialization response also had
length two but a different hash, consistent with the status changing after
session initialization.

Exhaustive comparison against the 65,536 possible two-byte status values,
combined with the upstream parser's rule that a nonzero first byte means
established, identifies the Linux/verification value as “remote TLS active”
and the initialization value as “remote TLS inactive.” No response bytes are
published.

The Linux capture is privately retained as
`captures/verimark-linux-first-status.pcap`:

```text
f4c64a313d68d5441fd8807d82e38ce49ad984cc325817727ec2c1964c8b2927
```

The capture contains 3,242 total bus records and seven records selected for
`047d:00f2`. Its only vendor-control records are the approved submit and
completion pair. The submit is `EINPROGRESS`, as expected for usbmon, and the
completion has status zero, length two, and the same response hash recorded by
the one-shot tool. No pairing, template, reset, firmware, ownership, or other
vendor request appears in the capture.

The tool claimed and released interface 1 successfully. Interface 0 reported
an active kernel driver before and after the request, and the user had already
confirmed browser FIDO operation after the Step 10 claim/release test. No
reset, configuration change, or kernel-driver detach occurred.

This closes the Step 11 transport query only. It does not authorize TLS session
establishment, pairing, ownership changes, enrollment, or verification.
