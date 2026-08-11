# Kensington transport backend contract

The Step 09 prototype in `prototype/` is the intended USB seam for adapting
`synaTudorMiS` to Kensington `047d:00f2`.

| Existing native operation | Kensington transport operation |
| --- | --- |
| Claim/release USB interface 0 | Claim/release physical interface 1 only |
| Bulk command OUT `0x01` | Capture-only endpoint-zero `0x40/0x16` OUT |
| Bulk response IN `0x81` | Capture-only endpoint-zero `0xc0/0x17` IN |
| TLS status `0xc0/0x14` | Same endpoint-zero request, exactly two bytes |
| Seven-byte interrupt `0x83` | Same endpoint and event length |

The capture-only operations are available solely to the mock/replay mode.
They are not a live allowlist because their payload/session semantics are not
yet proven. Short IN responses are accepted for `0xc0/0x17`, matching the
Windows traces, while the TLS-status and event operations require exact
lengths.

The transport result model keeps stall, timeout, cancellation, disconnect,
short packet, protocol error, and policy rejection distinct. Its structured
log record exposes setup fields and lengths but cannot expose payload bytes.

Step 12 resolves the command-OUT length field: all 68 supplied `0x16` writes
are zero-padded to an eight-byte boundary, and `wValue` is the unpadded logical
length modulo eight. `prototype/kensington_session.c` reproduces this rule
offline. It does not widen the live allowlist.

Integration into libfprint will require a thin asynchronous adapter from the
callback contract to `FpiUsbTransfer`. No such adapter and no live USB backend
is included in Step 09.
