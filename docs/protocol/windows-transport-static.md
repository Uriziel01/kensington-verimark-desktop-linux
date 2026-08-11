# Static Kensington transport specification

This is a static-analysis table, not a permission to send USB traffic. Values
marked unknown must be supplied by a successful Windows trace before live code
uses them.

| Property | Status | Evidence / consequence |
| --- | --- | --- |
| Physical interface | Confirmed: `MI_01` | INF binds `047d:00f2&MI_01`; `MI_00` remains FIDO/HID |
| Endpoint `0x83` | Confirmed available | Vendor interrupt-IN endpoint on physical `MI_01`; event use still needs runtime correlation |
| Bulk endpoint mode | Confirmed absent on Kensington topology | Static mode selection therefore chooses internal mode 1 |
| Command OUT path | Strong inference: endpoint zero | Mode-1 dispatch reaches `palWinUsbBulkWriteEp0InEp0Out` |
| Response IN path | Strong inference: endpoint zero | Same mode-1 dispatch and function name indicate endpoint-zero response |
| `bmRequestType` | Unknown from static evidence | Resolved by the capture section below |
| `bRequest` | Unknown from static evidence | Resolved by the capture section below |
| `wValue`/`wIndex` | Unknown from static evidence | Capture analysis later proves the OUT remainder rule and `wIndex=0` |
| Request length/chunking | Unknown from static evidence | Capture analysis later proves per-message eight-byte padding; no multi-transfer chunking rule is inferred |
| Event format | Unknown | Driver can read seven event bytes after raw-HID report byte `0x12`, or read WinUSB interrupt data; the active branch is unresolved |
| HID participation | Unknown | Only a successful initialization/verification capture can settle it |

The failed issue capture must not be used as a transport fixture. Its
`GET_VERSION` byte was sent to HID endpoints `0x01`/`0x81`, which are the FIDO
interface, and no biometric vendor-control or `0x83` event exchange occurred.

## Capture-confirmed Windows transport

The three USBPcap pcapng captures supplied from the working Windows 11 VM use
link type 249 and identify the reader as `047d:00f2`. After identity filtering,
all three contain endpoint-zero vendor control traffic. The two verification
captures also contain successful seven-byte completions on endpoint `0x83`.
The observed setup fields are:

| Direction | Setup family | Observed values | Observation |
| --- | --- | --- | --- |
| OUT | `0x40/0x16` | `wValue` `0x0000`, `0x0001`, `0x0002`, `0x0004`, `0x0006`, `0x0007`; `wLength` 8–616 | Plain Tudor or TLS message; zero-padded to eight bytes, with logical-length remainder in `wValue` |
| IN | `0xc0/0x14` | `wLength=2` | Remote TLS status; inactive during initialization and active during verification/Linux query |
| IN | `0xc0/0x17` | `wValue=0x0000` or `0x8000`; `wLength` 38–4096 | Plain Tudor response before TLS, then direct TLS records; short completions are normal |
| IN | `0xc0/0x1a` | `wLength=1` | Response length 1 in all supplied traces |
| OUT | `0x40/0x19` | `wValue` `0x0000` or `0x0001`; `wLength=0` | No data payload |
| OUT | `0x40/0x1b` | `wValue=0x0000`; `wLength=0` | No data payload |

The user-labeled match and non-match traces share the same vendor transaction
prefix through an IN request `0xc0/0x17`, `wLength=1671`. The corresponding
response has 206 captured bytes in `verimark-match.pcapng` and 31 captured
bytes in `verimark-nomatch.pcapng`; both USB transfers complete with status
zero. This is a confirmed sensor/session response divergence, not a decoded
match or non-match opcode. The payloads are not treated as plaintext BMKT
responses because the Windows driver contains a TLS/session boundary and the
capture report stores hashes and lengths only.

The verification traces contain four seven-byte `0x83` completions each. The
initialization trace contains two zero-length records with an otherwise
unknown USBPcap transfer number; those records remain explicitly unknown.
The verification traces also contain `0x81` submit records, but no captured
HID payload. The evidence therefore supports using `MI_01`/endpoint `0x83`
for the observed biometric operation without claiming that the driver's
conditional HID branch can never be active.
