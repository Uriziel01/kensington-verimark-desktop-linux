# `synaTudorMiS` gap matrix

This matrix separates what the Windows captures establish from what still
needs an implementation or another offline proof. It is deliberately not a
live-device protocol specification.

| Area | `synaTudorMiS` baseline | Kensington evidence | Gap / status |
| --- | --- | --- | --- |
| Physical interface | Existing transport assumes its configured interface and pipes | Windows package binds physical `MI_01`; captures identify `047d:00f2` | Add an explicit physical-interface selector; never map relative interface zero to `MI_00` |
| Command transport | Native code uses Tudor USB request/reply paths | Endpoint-zero `0x40/0x16` OUT and `0xc0/0x17` IN are confirmed | New endpoint-zero backend required; setup fields are known, operation mapping is not |
| Event transport | Seven-byte interrupt event model and endpoint `0x83` are present in upstream sources | Four successful seven-byte `0x83` completions in each verification trace | Strong transport match; event byte semantics still need an offline fixture/parser |
| HID path | Driver has a conditional HID event capability | Only zero-payload `0x81` submits/completions are present; no HID payload accompanies the result | Do not implement or detach `MI_00`; leave conditional branch unsupported until separately proven |
| Session/TLS | `synaTudorMiS` contains native TLS 1.2 and `0xc02e` code | Handshake records, Tudor `TLS_DATA` prefix, direct established records, eight-byte OUT padding, and server-selected `0xc02e` are confirmed | Offline framing is implemented; live establishment still needs matching pairing material and a checkpoint |
| BMKT verification | Native source names BMKT verify commands and result handling | Result-correlated response differs at the same `0xc0/0x17`, `wLength=1671` transaction | Association is strong; plaintext BMKT result is not decoded |
| Pairing | Native source auto-pairs when persistent data are absent | The working Windows host has matching material; the driver references DPAPI and `Software\\Synaptics\\PairingData` | Fail closed instead of auto-pairing; Windows export/import or Linux replacement pairing requires a separate decision |
| Safety boundary | Native code needs an allowlisted transport boundary | Captures include stateful opaque requests and cleanup traffic | Implement replay/mock first; block unknown and state-changing operations |

## Offline fixture status

The decoder can replay the structure of the captures as redacted metadata:
identity filtering, control setup correlation, endpoint/event lengths, status,
and payload hashes. It does not replay live USB effects and does not claim
that a response hash is a decoded protocol value.

The first useful native implementation slice is therefore a mockable transport
interface with capture fixtures, not a live vendor request. It can be
implemented after the architecture checkpoint in `PLAN.md`.
