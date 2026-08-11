# Upstream and license matrix

Revisions are pinned in `evidence/manifests/upstream-revisions.txt`. The
matrix records what was inspected locally and prevents a research clone from
silently becoming a runtime dependency.

| Project/revision | License path | Reusable material | Boundary / risk |
| --- | --- | --- | --- |
| `Popax21/synaTudor` `31dfdb0` | `upstream/synaTudor/LICENSE` | Tudor host concepts, WinAPI/WDF emulation, TOD integration | UMDF2-style `FxDriverEntryUm`; does not host this UMDF1 COM DLL and previously mapped relative interface 0 to physical `MI_00` |
| `vojtapl/synaTudorMiS` `5452637` | `upstream/synaTudorMiS/LICENSE`, `upstream/synaTudorMiS/libfprint/libfprint/COPYING` | Native TLS, pairing, BMKT, enrollment/identify state machines | Existing transport assumes bulk endpoints and interface 0; sample pairing data and persistence need production hardening |
| `francescomcrtl/synaptics-00da-linux` `feca20d` | `upstream/synaptics-00da-linux/README.md` and patch headers | A narrowly scoped device-table adaptation and compatibility stubs | Still relies on the UMDF2 host; no Kensington transport evidence |
| `Fadhil-Sabar/advan-workplus-ft9338-linux` `d5a6ca1` | `upstream/advan-workplus-ft9338-linux/LICENSE` | Offline reverse-engineering, mock/replay, side-by-side installation and rollback patterns | FocalTech raw-image/matcher architecture is not a Tudor Match-in-Sensor protocol |
| `microsoft/Windows-Driver-Frameworks` `b6191d9` | `upstream/Windows-Driver-Frameworks/LICENSE` | Authoritative UMDF/WDF interface names and lifecycle references | Reference material only; not a substitute for implementing a UMDF1 host |

The current implementation decision remains deferred at the live-device
boundary. The findings support native protocol reuse behind a new Kensington
transport, but a successful Windows initialization and verification capture is
required before choosing control framing, event source, or TLS/BMKT dialect
compatibility. A UMDF1 host remains a fallback if an opaque operation is shown
to be essential and cannot be reproduced safely.
