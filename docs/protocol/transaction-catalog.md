# Redacted Windows transaction catalog

This catalog is derived offline from the three user-provided USBPcap pcapng
files. Raw captures stay ignored and private. Recreate the machine-readable
redacted report with:

```text
python3 tools/verimark_trace_report.py --usb-id 047d:00f2 \
  captures/verimark-init.pcapng \
  captures/verimark-match.pcapng \
  captures/verimark-nomatch.pcapng
```

The report includes one entry for every paired control transaction, payload
lengths, status values, and payload hashes. This document records the
stable protocol conclusions without copying request or response bytes.

## Capture inventory

| Capture | SHA-256 | Selected records | Vendor control records / pairs | `0x83` completions |
| --- | --- | ---: | ---: | ---: |
| `verimark-init.pcapng` | `9b8238593f4f530608760d53e91c9361ac195974bc7feb5df16798ec04cc6f18` | 129 | 96 / 48 | 2 zero-length |
| `verimark-match.pcapng` | `efd4c5d3b9085c371d9e1f7a73cd51270e642b5e88f2e9662d2e4e42f4cfe6a7` | 113 | 96 / 48 | 4, seven-byte |
| `verimark-nomatch.pcapng` | `d5c0c06da8616185a680b112d0657b86524e319e055b58aebd73711e96650af` | 154 | 133 / 66 | 4, seven-byte; 2 unknown zero-length records |

The counts above are after USB identity filtering for `047d:00f2`; each
selected record is a USBPcap submit or completion. All observed vendor setups
have `wIndex=0`.

## Observed vendor setup families

| `bmRequestType` / `bRequest` | Direction | Observed `wValue` | Observed `wLength` | Capture-confirmed meaning |
| --- | --- | --- | --- | --- |
| `0x40/0x16` | OUT | `0x0000`, `0x0001`, `0x0002`, `0x0004`, `0x0006`, `0x0007` | 8, 24, 32, 40, 48, 56, 72, 88, 160, 616 | Plain Tudor command or TLS record stream, zero-padded to eight bytes; `wValue` is logical length modulo eight |
| `0xc0/0x14` | IN | `0x0000` | 2 | Remote TLS-session status; first byte nonzero means active |
| `0xc0/0x17` | IN | `0x0000`, `0x8000` | 38, 68, 71, 103, 109, 121, 135, 137, 153, 1671, 185, 208, 256, 459, 4096 | Plain Tudor response before TLS, then unpadded TLS record stream; short completion is valid |
| `0xc0/0x1a` | IN | `0x0000` | 1 | One-byte response; operation mapping unknown |
| `0x40/0x19` | OUT | `0x0000`, `0x0001` | 0 | No-data request; operation mapping unknown |
| `0x40/0x1b` | OUT | `0x0000` | 0 | No-data request; operation mapping unknown |

The OUT request lengths are padded transfer lengths, not command lengths. The
logical length is the final full eight-byte blocks plus `wValue` valid bytes;
the remaining bytes are zero. No encrypted application-data body is treated
as a plaintext BMKT command.

## Session classification

`tools/verimark_session_report.py` validates all request padding and emits only
command IDs, lengths, and TLS metadata. The initialization trace has nine
plain commands, two `TLS_DATA` handshake frames, and eleven direct TLS record
streams. Its handshake selects suite `0xc02e`. The match and non-match traces
contain 19 and 27 command-OUT frames respectively, all direct TLS application
data. Full reasoning and the pairing boundary are in
`docs/protocol/pairing-state.md`.

## Match/non-match correlation

The files are labeled by the user's Windows UI outcome. Their vendor-control
shape sequence has the same prefix through the 30th vendor pair. The aligned
transaction is:

| Capture | Completion record | Setup | Response length | Response SHA-256 |
| --- | ---: | --- | ---: | --- |
| Match | 1389 | `0xc0/0x17`, `wValue=0`, `wLength=1671` | 206 | `365ba02e05b07c128c9871ec945831e109250849addd5025778d0576b8fd3530` |
| Non-match | 1363 | `0xc0/0x17`, `wValue=0`, `wLength=1671` | 31 | `1105148bed81433ef4b093654c1089d5ea6df8b4ed081601fd7425edbd9269dd` |

Both transfers completed with status zero. This is sufficient to identify a
capture-confirmed response divergence associated with the two UI outcomes.
Both response bodies are complete TLS application-data records. It is not
sufficient to name their plaintext as `BMKT_RSP_VERIFY_OK` or
`BMKT_RSP_VERIFY_FAIL`: the matching session key is unavailable, so only
hashes, lengths, and TLS record metadata are retained.

## Events and unresolved records

The match and non-match traces each contain four successful seven-byte
completion payloads on endpoint `0x83`. The initialization trace contains two
zero-length records with USBPcap transfer number `0xfe`; the non-match trace
contains two additional zero-length `0xfe` records, one with NTSTATUS
`0xc0010000` and one successful completion. The decoder preserves these as
unknown rather than guessing a transfer type.

The verification traces also contain `0x81` interrupt submit records, but no
captured HID payload. The supplied traces therefore support the observed
biometric event path on physical `MI_01`/`0x83`; they do not prove that the
driver's conditional HID event branch is impossible in another state.

## Consequences for implementation

* The transport adapter must target physical `MI_01`, use endpoint-zero
  request/response control transfers, and expose endpoint `0x83` events.
* TLS record framing may be parsed, but encrypted application bodies remain
  opaque until a separately approved session can decrypt them.
* The aligned response-length difference is a fixture for offline correlation,
  not permission to send the request to Linux.
* No pairing, enrollment, deletion, reset, firmware, or ownership operation is
  reconstructed or enabled by this catalog.

## First Linux comparison

After explicit approval, Linux sent one `0xc0/0x14`, `wValue=0`, `wIndex=0`,
`wLength=2` request on physical `MI_01`. It completed successfully with a
two-byte response whose SHA-256 is
`47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254`.
This is exactly the response hash in both Windows verification captures. The
usbmon capture contains no other vendor request. Full redacted details are in
`docs/linux/first-live-query.md`.

## First encrypted Linux verification attempt

The approved standalone match attempt established TLS, configured events,
captured one fingerprint frame, received two successful seven-byte `0x83`
events, disabled events, and finished the frame. The subsequent optional
`IMAGE_METRICS` (`0x9d`) application command returned plaintext status
`0x0401`, `VCS_RESULT_SENSOR_BAD_CMD`, before identify could run.

The private capture contains eleven endpoint-zero command/response pairs with
valid padding: two handshake exchanges, eight encrypted application exchanges,
and one authenticated close-alert exchange. TLS ended inactive and the tool
reported `MI_00` still kernel-owned. This establishes a Kensington firmware
dialect difference from the upstream proof-of-concept; the verification path
now omits `0x9d` rather than treating quality metadata as required.

The revised second attempt contains the same total of eleven correctly framed
pairs, now with `IDENTIFY` (`0x99`) replacing image metrics. The encrypted
identify response is a 31-byte TLS application record and the host state
machine reported the decrypted result only as non-match. Two seven-byte
`0x83` events completed successfully. The final exchange is an authenticated
close alert, and the reported remote TLS state is inactive. This proves the
native non-match path without exposing the status body, identifiers, score, or
biometric data.

## Linux enrollment comparison

The approved Linux enrollment capture contains 106 endpoint-zero
command/response pairs: two Tudor TLS handshake pairs, 103 encrypted
application pairs, and one authenticated close-alert pair. All outbound
padding and `wValue` calculations validate. Endpoint `0x83` contains 30
successful seven-byte event completions and five bounded timeout completions,
with no unknown USB records.

The host's redacted state report classifies the 103 application commands as
ten frame acquires, ten frame finishes, 40 event configurations, 30 event
reads, and 13 enrollment operations: one start, ten add-image, one commit, and
one finish. Seven samples were accepted, three rejected, and progress reached
100 percent before the sole commit. No decrypted command body, sensor template
identifier, user identifier, image, or exact quality value is retained in this
catalog.

## Linux positive verification

Verification of the newly enrolled Linux test finger reports a sensor-side
match. Its private capture contains eleven endpoint-zero pairs with valid
padding: two handshake, eight encrypted application, and one authenticated
close-alert exchange. Two seven-byte `0x83` events complete successfully after
two bounded timeouts, and there are no unknown USB records.

The encrypted identify response is 206 bytes with requested `wLength=1671`.
That is the same response length as the Windows positive-match capture and
differs from the 31-byte response in the earlier native non-match attempt.
TLS encryption makes the payload hashes session-specific, so response shape
and the redacted host result are correlated without exposing match statistics
or identifiers.

## Linux deliberate non-match

The separate different-finger attempt reports sensor-side non-match and has
the same eleven-pair safe sequence as the positive test. Its two expected
seven-byte events succeed after one bounded timeout, all endpoint-zero framing
checks pass, TLS closes, and there are no unknown USB records.

The identify response is a 31-byte encrypted application record with requested
`wLength=1671`, matching the native pre-enrollment non-match shape and sharply
differing from the 206-byte positive response. The paired Linux captures now
provide the required match/non-match discriminator without using `MI_00`
presence or exposing biometric data.
