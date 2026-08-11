# One-shot Linux pairing procedure

## Scope and approval

The user selected Option B on 2026-08-11: replace the reader's current host
pairing with a newly generated Linux pairing. This explicitly accepts that
Windows Hello verification and fingerprints stored for the previous pairing
may stop working and may require re-enrollment.

This approval covers one `PAIR` attempt only. It does not approve ownership
reset, storage format, template deletion, enrollment, firmware work, USB
reset, configuration changes, or detaching `MI_00` from `usbhid`.

The approved live pairing completed successfully on 2026-08-11.

## Offline-validated tool

`tools/verimark_pair.py` is dry-run-only unless all three live flags are
present. The live path:

1. requires exactly one `047d:00f2` reader with `MI_00` still kernel-owned and
   vendor `MI_01` unbound;
2. claims only physical interface 1;
3. reads the two-byte remote TLS status;
4. if necessary, performs the capture-confirmed plaintext `GET_VERSION` / TLS
   alert exchange once to clear the stale Windows TLS session;
5. reads and validates firmware, provision, and advanced-security state;
6. writes a root-owned pending private key before changing pairing;
7. submits one 401-byte `PAIR` command in a 408-byte padded `0x40/0x16`
   transfer and reads one 802-byte `0xc0/0x17` response;
8. verifies that the returned host certificate matches the private key and
   validates the sensor certificate with the pinned firmware signing key;
9. stores an 868-byte pairing bundle at
   `/var/lib/fprint/verimark/047d-00f2/pairing.bin`, mode `0600`, and releases
   `MI_01`.

Payloads, private keys, certificates, and sensor identifiers are not printed.
The root-only file is acceptable for this isolated prototype. Encryption or
TPM sealing remains required before production deployment.

Run the no-USB dry run at any time:

```text
python3 tools/verimark_pair.py
```

## Live procedure

The current reader is on USB bus 1. Re-run `python3 tools/verimark_probe.py`
after reconnecting it; if the reported bus changes, replace `usbmon1` below.

In terminal A:

```text
sudo modprobe usbmon
sudo tcpdump -i usbmon1 -w /tmp/verimark-linux-pairing.pcap
```

Leave that running. In terminal B, from the project root:

```text
sudo python3 tools/verimark_pair.py \
  --execute-new-pairing \
  --accept-windows-loss \
  --approval-token NEW_LINUX_PAIRING_ONCE \
  --capture-file /tmp/verimark-linux-pairing.pcap
```

Do not rerun the command if it reports an error. A retained
`pairing.pending` means the private half was preserved for recovery review and
automatic retry is intentionally blocked.

After terminal B exits, stop tcpdump with Ctrl-C in terminal A. Keep the raw
capture private. Review only its transaction shapes and hashes before TLS
session establishment.

## Expected safe result

The JSON result must report:

* `success: true`;
* `pair_attempts: 1`;
* `pairing_file_mode: "0600"`;
* `hid_kernel_active_after: 1`;
* every reset, format, deletion, ownership, and firmware field as false.

The next separate operation is a TLS establishment smoke test using the saved
pairing. Enrollment remains a distinct Step 13 checkpoint.

## Recorded result

The tool reported one successful `PAIR`, firmware `10.1.3235317`, provision
state 3, advanced security and key flag set, stale-session clearance complete,
final TLS state inactive, and `MI_00` still kernel-owned. It reported no reset,
configuration change, driver detach, ownership reset, storage format, template
deletion, firmware action, or secret logging.

The private capture is `captures/verimark-linux-pairing.pcap`, mode `0600`,
size 467823, SHA-256
`e44783883d5d894d1b3863576a56e0045e8a5299f7f03fbf308841c2985ebc8d`.
Offline decoding confirms nine vendor transfers:

1. active TLS status read;
2. one padded `GET_VERSION` write;
3. one 31-byte TLS alert response;
4. inactive TLS status read;
5. one padded `GET_VERSION` write;
6. one successful 38-byte version response;
7. one 401-byte logical / 408-byte wire `PAIR` command;
8. one successful 802-byte `PAIR` response;
9. final inactive TLS status read.

Each USB transfer appears as a submit/completion pair in usbmon. The capture
also contains unrelated kernel-owned HID traffic from `MI_00`; the pairing
tool itself never opened or transferred on that interface.
