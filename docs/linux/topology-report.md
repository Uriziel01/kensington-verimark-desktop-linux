# Linux topology and access report

Date: 2026-08-11

The standard-library probe found one Kensington VeriMark Desktop reader at
USB ID `047d:00f2`. Its serial number was omitted. The observed topology was:

| Interface | Class | Driver | Endpoints |
| --- | --- | --- | --- |
| Physical 0 | HID `03/00/00` | `usbhid` | interrupt OUT `0x01`, interrupt IN `0x81`, 60-byte packets |
| Physical 1 | vendor `ff/00/00` | unbound | interrupt IN `0x83`, 8-byte packet |

The device was full-speed (12 Mbps). The probe then opened the device through
libusb, confirmed that the kernel driver remained active on interface 0,
claimed physical interface 1, and immediately released it. Both libusb calls
returned status zero. Before and after the operation, interface 0 reported an
active kernel driver and interface 1 reported none.

The probe contains no transfer, reset, set-configuration, or detach call. It
therefore sent no vendor request and did not detach `usbhid`. A simultaneous
usbmon verification could not be collected because this user cannot read
`/sys/kernel/debug/usb/usbmon/1u`; this limitation is recorded rather than
silently treating code inspection as packet-capture proof.

Reproduce the descriptor-only check:

```text
python3 tools/verimark_probe.py
```

Reproduce the claim/release check:

```text
python3 tools/verimark_probe.py --claim-release
```

The remaining human check is to confirm browser FIDO operation after the
claim/release test. No code in this step opens, detaches, or writes interface
0.
