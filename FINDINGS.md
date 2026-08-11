# Kensington VeriMark `047d:00f2` investigation findings

Snapshot date: 2026-08-11

This document preserves the investigation completed before implementation was paused. It is a handoff, not a claim that Linux support is complete.

## Outcome so far

The authoritative Windows package is a Synaptics WBDI **UMDF 1.11 COM driver**, not the UMDF2-style DLL that current `synaTudor` knows how to host. The biometric device is physical USB interface 1 (`MI_01`). On this Kensington topology the driver selects an endpoint-zero command/response mode and has endpoint `0x83` available for events. It also contains a conditional raw-HID event path, so a working Windows capture is still needed to determine whether interface 0 participates during biometric operations.

The existing issue #51 capture did not reach the biometric protocol. It sent the Tudor `GET_VERSION` byte to interface 0's FIDO/HID endpoints and timed out. This explains the earlier failure without showing that the biometric protocol or reader is incompatible.

The leading implementation path is therefore:

1. Capture and specify the Kensington endpoint-zero transport.
2. Reuse the native Tudor/TLS/BMKT work in `synaTudorMiS` behind a new transport backend.
3. Keep a UMDF1 compatibility host only as a fallback if an essential opaque driver operation cannot be reproduced natively.

No vendor command, pairing operation, reset, template operation, firmware operation, or other state-changing USB request was sent during this investigation. The live device was queried only for standard USB descriptors with `lsusb`.

## Evidence inspected

- The full supplied handoff and `windows_terminal_output.log`.
- Every file in `VeriMarkDriver/`, including the INF, catalog, PE imports/exports, version resources, strings, and selected disassembly.
- The current contents of Popax21/synaTudor issue #51 and its attached PCAP.
- Current local checkouts of `synaTudor`, `synaTudorMiS`, `synaptics-00da-linux`, `advan-workplus-ft9338-linux`, and Microsoft's Windows Driver Frameworks repository.
- The attached reader's standard USB descriptors on Linux.

Local upstream revisions used for this snapshot:

| Project | Revision |
|---|---|
| `Popax21/synaTudor` | `31dfdb06107fd1c35c9f9ceae72617e98eccc43a` |
| `vojtapl/synaTudorMiS` | `5452637c1f67fb35b859571ffd5b594f9225d08f` |
| `francescomcrtl/synaptics-00da-linux` | `feca20d8cd0fc65876aaba00bb364fcdc577b572` |
| `Fadhil-Sabar/advan-workplus-ft9338-linux` | `d5a6ca13dfee8793a2f387405fedeaad03684f33` |
| `microsoft/Windows-Driver-Frameworks` | `b6191d9543441329154da32f7ab9bdd97228dd3c` |

The workspace itself was not a Git repository at the time of this snapshot. The directories under `upstream/` are research clones and the issue attachment is at `captures/verimark-047d-00f2.pcap.gz`.

## Hardware and interface topology

Live descriptors confirm:

| Item | Value |
|---|---|
| Device | Kensington VeriMark Desktop K62330WW |
| USB ID | `047d:00f2` |
| Product | `VeriMark DT Fingerprint Key` |
| Serial of test unit | redacted; retained only in private evidence |
| Speed | USB full speed, 12 Mbps |
| Endpoint 0 max packet | 8 bytes |
| Configuration | 1, two interfaces, remote wake, 100 mA |

| Physical interface | Class | Endpoints | Confirmed role |
|---|---|---|---|
| 0 / `MI_00` | HID `03/00/00` | interrupt OUT `0x01`, interrupt IN `0x81`, 60 bytes | FIDO/U2F/WebAuthn, handled by `usbhid` on Linux and `HidUsb` on Windows |
| 1 / `MI_01` | vendor `ff/00/00` | interrupt IN `0x83`, 8 bytes | Windows biometric function, unbound on Linux and handled by `WUDFRd` on Windows |

The Windows log confirms `usbccgp` for the composite parent, `HidUsb` for `MI_00`, and `WUDFRd` for `MI_01`.

The earlier FIDO result remains decisive: this unit does not advertise built-in FIDO user verification. An unregistered finger can satisfy FIDO user presence, so `pam_u2f` would not provide fingerprint identity verification.

## Exact Windows driver architecture

The package is Synaptics WBDI driver version `6.0.9.1132`, dated 2020-12-15. The catalog is signed by Microsoft Windows Hardware Compatibility Publisher.

The INF binds the biometric stack to exactly:

```text
USB\VID_047D&PID_00F2&MI_01
USB\VID_06CB&PID_00DE&MI_01
```

It never binds the biometric driver to `MI_00`.

The installed stack is:

```text
Windows Biometric Framework
  -> synaFpAdapter132.dll
  -> WBDI IOCTL/device boundary
  -> synaWudfBioUsb132.dll (UMDF 1.11 sensor/protocol driver)
  -> WUDFRd + WinUSB lower filter
  -> physical MI_01
```

INF details:

- `UmdfLibraryVersion=1.11.0` and KMDF WinUSB `1.11`.
- `DriverCLSID={96710705-B080-4B29-A3EC-B16935AE663A}`.
- Main service binary `%12%\UMDF\synaWudfBioUsb132.dll`.
- Includes `WINUSB.INF`; installs `WUDFRd` as function service and WinUSB as lower filter.
- UMDF process sharing is disabled and device access is exclusive.
- WinBio `SensorMode=2` (Advanced) and `SystemSensor=1`.
- `synaFpAdapter132.dll` is configured as sensor, engine, and storage adapter and marked `SignatureAttributes.WindowsHello`.
- Primary database GUID `{625AC644-29F2-4D93-B26B-96E97C4C35B1}`; VSM configuration database GUID `{11CF5CC2-432D-4A2D-968D-B85FC3D163AB}`.
- `WBFResetService132.exe` is installed as an automatic service.
- WinUSB idle/power policies and remote-wake behavior are configured.

### COM entry path

`synaWudfBioUsb132.dll` exports:

```text
DllGetClassObject
Microsoft_WDF_UMDF_Version
```

The latter encodes UMDF version 1.11. The DLL does **not** export `FxDriverEntryUm`.

Static disassembly confirms that `DllGetClassObject`:

1. Compares the requested class with the INF's CLSID `{96710705-B080-4B29-A3EC-B16935AE663A}`.
2. Constructs a normal five-method `IClassFactory`.
3. Recognizes `IID_IClassFactory={00000001-0000-0000-C000-000000000046}`.
4. Creates a callback object whose vtable and nearby `CBiometricDriver::OnDeviceAdd` string are consistent with the UMDF1 driver-entry lifecycle.

The callback object recognizes `{1BEC7499-8881-4F2B-B01C-A1A907304AFC}`. Its symbolic name is very likely the relevant UMDF1 driver-entry callback interface, but that exact name has not yet been corroborated against the matching old WDK header. The GUID and object behavior are confirmed; the symbolic label remains an inference.

This corrects an important architectural misconception: `DllGetClassObject` is not a small vendor API that can be called with a thin COM wrapper. Hosting this DLL requires a meaningful portion of the UMDF1 COM object model and lifecycle (`IDriverEntry`-like callbacks, driver/device initialization, USB target objects, I/O requests, and related framework services).

## Binary roles

| Binary | Architecture and role | Relevant exports/behavior |
|---|---|---|
| `synaWudfBioUsb132.dll` | x86-64; the actual sensor, USB, protocol, TLS, pairing, template, and Match-in-Sensor/BMKT driver | `DllGetClassObject`, `Microsoft_WDF_UMDF_Version`; dynamically resolves WinUSB |
| `synaFpAdapter132.dll` | x86-64; Windows Biometric Framework adapter/proxy, not the USB implementation | `WbioQuerySensorInterface`, `WbioQueryEngineInterface`, `WbioQueryStorageInterface`; uses `CreateFileW`/`DeviceIoControl` |
| `WBFResetService132.exe` | x86-64 reset/restart service using SetupAPI and SCM APIs | Strings include both supported VID/PID pairs; automatic service |
| `synaFpCoInstaller132.dll` | x86-64 installation helper | `synaFpCoInstallerEntry` |
| `WudfUpdate_01011.dll` | Microsoft UMDF 1.11 installer/update component from 2012 | Installer component, not runtime protocol code |
| `SynaCP132.dll` | x86-64 legacy Windows 7 Credential Provider using public WinBio APIs | `DllCanUnloadNow`, `DllGetClassObject` |
| `KensingtonFingerprintApplication.exe` | 32-bit .NET management UI | Not the USB transport driver |

The main DLL imports or uses facilities from `USER32`, `WTSAPI32`, `CFGMGR32`, `ole32`, `ADVAPI32`, `CRYPT32`, `bcrypt`, and `KERNEL32`. Examples include a hidden-window/message loop and power notifications, device-interface discovery, registry and ETW operations, DPAPI, symmetric/asymmetric cryptography, signing and verification, threads, synchronization, `CreateFile`, `ReadFile`, `WriteFile`, and `DeviceIoControl`.

WinUSB functions do not appear in the static import table because the DLL dynamically loads `WINUSB.DLL` and resolves them at runtime.

Other high-value static evidence in the main DLL includes:

- Tudor command names and framing logic.
- TLS/session, pairing, template, and BMKT Match-in-Sensor operations.
- Pairing registry path `Software\Synaptics\PairingData`.
- DPAPI plus substantial CryptoAPI/CNG use, implying sensitive host-side pairing/session material.
- PDB path `D:\Jenkins\workspace\Kensington-132\HDRFP-6678\sw\niseWrappers\wbf\wbdi\driver\x64\Release\OutDir\synaWudfBioUsb132.pdb`.

## USB behavior recovered from the Windows DLL

### Certain

- The installed biometric driver owns physical `MI_01`.
- It enumerates WinUSB pipes and records bulk OUT, bulk IN, and interrupt IN separately.
- Transport mode selection is:
  - both bulk directions present: internal mode 0;
  - bulk IN only: internal mode 2;
  - otherwise: internal mode 1.
- Kensington `MI_01` has no bulk endpoints, so the driver selects mode 1.
- The binary contains the named functions `palWinUsbBulkReadEP0`, `palWinUsbBulkWriteEp0InEp1Out`, and `palWinUsbBulkWriteEp0InEp0Out`.
- The mode-1 write dispatch reaches the `Ep0InEp0Out` path. This strongly identifies endpoint zero as both command OUT and response IN for this topology.
- Endpoint `0x83` is available as the WinUSB interrupt/event pipe.

### Conditional HID capability

The main driver can also enumerate a path matching:

```text
\\?\HID#VID_%04X&PID_%04X
```

It opens that HID device with `CreateFile`, reads a raw HID report, requires first byte `0x12`, and copies the next seven event bytes. If the HID context is not active, it instead reads the WinUSB interrupt pipe.

This proves the driver is capable of using physical interface 0 for event delivery. Static analysis has not yet proved whether that branch is enabled for `047d:00f2`. Therefore:

- do not assume interface 0 participates;
- do not assume interface 1 is the complete runtime path;
- do not send speculative biometric commands through the FIDO interface;
- settle the question with a successful Windows biometric capture.

### Still unresolved

- Exact endpoint-zero `bmRequestType`, `bRequest`, `wValue`, `wIndex`, length, chunking, and framing fields for each command direction.
- Whether `0x83` provides seven raw event bytes plus framing/padding or another eight-byte format.
- Whether the Kensington branch opens the HID interface during biometric initialization or verification.

## Diagnosis of issue #51 and its PCAP

The issue attachment is a Linux `usbmon` classic PCAP, not a working Windows capture. For the reader at bus/device address `1:23`, it confirms the two-interface descriptor layout but records the failed experimental path:

- one byte `01` is repeatedly sent to endpoint `0x01`;
- the code waits for 38 bytes on endpoint `0x81`;
- the reads time out or are cancelled after about two seconds;
- there is no endpoint `0x83` traffic and no biometric vendor-control exchange.

Byte `0x01` is the Tudor `GET_VERSION` command, but endpoints `0x01`/`0x81` belong to the FIDO HID interface. It is not a valid CTAPHID message in this form.

The cause is visible in current `synaTudor`:

- `libtudor/src/tudor/driver.c` requires the UMDF2-style `FxDriverEntryUm` export.
- Its WDF USB emulation exposes the whole composite device.
- `WdfUsbTargetDeviceGetInterface(0)` maps directly to physical interface 0.

On Windows, DLL 132 is bound to `MI_01`, so the driver's relative interface zero is physical interface 1. In the Linux emulation, relative zero became physical interface 0. The issue experiment therefore exercised FIDO HID, not the biometric transport. A reported higher-level status of zero is not evidence of a valid sensor response because no reply arrived.

## Upstream comparison

| Project | What is reusable | Why it is not a direct solution |
|---|---|---|
| `synaTudor` | PE loading, WinAPI emulation, WDF/libusb concepts | Its loader and WDF function table target UMDF2 `FxDriverEntryUm`; DLL 132 is UMDF1 COM. Its physical/relative interface mapping caused the failed test to choose HID interface 0. |
| `synaTudorMiS` | Native Tudor commands, TLS, pairing, BMKT enrollment/identify, template operations, and experimental libfprint state machines | Current USB code assumes interface 0 with bulk OUT `0x01`, bulk IN `0x81`, and interrupt IN; Kensington needs an endpoint-zero/interface-1 transport. Sample pairing and persistence behavior also require production hardening. |
| `synaptics-00da-linux` | Examples of extra USER32/WTS/Win32/WDF compatibility stubs and a successful adaptation method | Still extends the UMDF2/FxDriverEntry host; it does not bridge the UMDF1 COM ABI. |
| `advan-workplus-ft9338-linux` | Useful reverse-engineering and hybrid-reuse methodology | FocalTech raw-image transport and isolated matcher architecture differ materially from this Synaptics Match-in-Sensor device. |

The matching Tudor/BMKT strings, TLS/pairing behavior, seven-byte event model, and `0x83` endpoint make `synaTudorMiS` the strongest reusable base for the higher protocol. This is a strong hypothesis, not yet a live-device proof of dialect compatibility.

## Recommended engineering decision

Prefer native protocol reuse (Path B): implement a Kensington communication backend for physical `MI_01`, endpoint-zero command/response transfers, and the capture-confirmed event source; then connect it to the existing Tudor/TLS/BMKT implementation.

Do not begin with a full UMDF1 host. It would require substantially more framework emulation and would leave a proprietary binary in the runtime path. Keep it as a fallback only if captures demonstrate a required opaque operation that the native implementation cannot reproduce.

A hybrid path is not presently justified. It becomes relevant only if a narrowly isolated crypto/provisioning operation is the sole blocker and can be used without unsafe secret or biometric handling.

## Most informative next experiments

1. **Working Windows initialization capture.** Start USBPcap before attaching/passing through the reader, let driver `6.0.9.1132` reach idle, then stop. Preserve endpoint-zero setup fields, `0x83`, and any simultaneous `0x01`/`0x81` traffic.
2. **Paired verification comparison.** Capture one successful enrolled-finger verification and one deliberate non-match in separate files, recording UI timestamps. This is non-destructive and reveals events, Tudor/BMKT messages, TLS boundaries, and whether HID participates.
3. **Enrollment capture only if still needed.** Use a designated test finger and capture enrollment without deleting or replacing existing templates. This is state-changing and needs a separate checkpoint.

Only after experiments 1 and 2 should Linux send a vendor request. The first candidate is a capture-confirmed read-only version/status query implemented behind an allowlist, with a three-attempt stop limit and a simultaneous Linux usbmon trace.

## Remaining risks and unknowns

- Kensington firmware compatibility with `synaTudorMiS` TLS and BMKT details is not proven.
- Windows and Linux pairing may not coexist; replacing sensor ownership could invalidate Windows Hello data.
- Pairing material, keys, templates, and captures are sensitive and must not enter public Git history or logs.
- The precise biometric use (if any) of HID `MI_00` is unresolved.
- Bazzite is immutable; eventual installation must use a reversible development/package route rather than assuming a mutable Fedora host.
- A valid finished implementation must distinguish enrolled-finger success from deliberate non-match. Touch/presence alone is never acceptable.

## Evidence hashes

```text
d0c65d844f051a0895234b26144b39e9594b4e396fd9f5c8da95ee9c753402fb  VeriMarkDriver/KensingtonFingerprintApplication.exe
faa06fc48284ba6680c6bc95310f75370a2c1e5b5b75e3e8943a8778c502b41c  VeriMarkDriver/KensingtonFingerprintApplication.lnk
f133a280f301586915d702068ed983596326e65958aec651ba0d664953f2aff1  VeriMarkDriver/SynaCP132.dll
97a9d5fed55ea3627ff13d0247befcbf5c6f742f18ff03f87ee6b0f77dd948e4  VeriMarkDriver/WBFResetService132.exe
30db0f6a6d7c225b3b06655f59d404dafd9957a51ba921157135f72baaa78d3e  VeriMarkDriver/WudfUpdate_01011.dll
824576239bce6b1bfb55350050f2f4ee4d531c4f93018ad6d2635f77acbfc43f  VeriMarkDriver/synaFpAdapter132.dll
abb2e12c6bcd431e19b3e3f056cce589dc703155518aa55babe61f4453067140  VeriMarkDriver/synaFpCoInstaller132.dll
caeb399dede777eb5cefea8fabd016fac0089d32dee4b8d6411f7c9684ae36fa  VeriMarkDriver/synaUMDF.cat
df04c9dc8428d581f15d749985410d62b085401d8f195950f0045cfbb526c6c2  VeriMarkDriver/synaWudfBioUsb132.dll
25160d2c499e4daec6230f0215dd0f559d8419c349140634b22d968d58a70f5f  VeriMarkDriver/synawudfbiousb.inf
704d0bf90b46c51dc206549d488d5f6af22b42b7fac191bfba9d9df3b19b6cfa  windows_terminal_output.log
c218e7825f288905509dba2f7cf98e29424d08baf785543a7dc8a3a8e9dd4ef2  captures/verimark-047d-00f2.pcap.gz
```

## Confidence ledger

**Confirmed:** package version and signatures; PE architecture and exports/imports; INF binding and service stack; UMDF1 version and CLSID; binary roles; live USB topology; issue-PCAP endpoint traffic; current `synaTudor` interface mapping; the driver's conditional HID capability and endpoint-type mode selection.

**Strong inference:** `{1BEC...}` is the UMDF1 driver-entry callback IID; mode 1 uses endpoint zero in both directions; the native MiS protocol is the shortest viable implementation base.

**Unknown until a successful Windows capture:** exact control setup fields; actual HID participation for `047d:00f2`; precise event framing; complete TLS/BMKT compatibility; pairing coexistence.
