# Native libfprint validation

Step 14 uses the isolated `verimark-libfprint` worktree rather than modifying
the pinned upstream reference clone. The Kensington transport registers only
USB ID `047d:00f2`, claims physical interface 1, and leaves interface 0 to the
kernel HID/FIDO driver. It maps Tudor commands to endpoint-zero requests
`0x16`/`0x17` with the capture-confirmed eight-byte padding and `wValue`
remainder rule.

## Pairing import

The approved Linux pairing bundle was converted offline into libfprint's
versioned persistent-data format:

```text
sudo python3 tools/verimark_libfprint_pairing.py \
  --convert \
  --approval-token IMPORT_EXISTING_PAIRING_FOR_LIBFPRINT
```

The converter validated that the P-256 private key matched the host
certificate and that both certificates parsed. It wrote the 1082-byte output
to `/var/lib/fprint/verimark/047d-00f2/libfprint-persistent.bin` with mode
`0600`. It did not open USB, change the reader, or log pairing material.

## First libfprint open and list

The private smoke runner loaded that persistent data before opening the
device, established Tudor TLS through the new libfprint transport, listed
sensor storage, and closed the session:

```text
sudo worktrees/synaTudorMiS-verimark/libfprint/libfprint/\
.build-verimark/examples/verimark-smoke \
  --persistent /var/lib/fprint/verimark/047d-00f2/libfprint-persistent.bin \
  --operation list
```

The sensor reported one stored print and the runner returned `success: true`.
No identifiers, pairing bytes, biometric payloads, or serial number were
logged. Kensington list operations explicitly skip the inherited optional
DB2 cleanup, so this test performed no storage mutation.

The private mode-`0600` capture is
`captures/verimark-libfprint-list.pcap`, size 132379, SHA-256
`5b6ad8ebeb4470dd050ff65be0bfb38d74b57d20b47e551c39313b02a0c80125`.
Its 16 Tudor command/response pairs pass all endpoint-zero checks: command
padding is zero, wire lengths are multiples of eight, and every `wValue`
matches the logical-length remainder. TLS selected `0xc02e` and closed with an
encrypted alert. The capture contains no endpoint `0x83` biometric event and
no HID-interface transfer from the libfprint process.

Discovery/list is complete. Match, deliberate non-match, cancellation
recovery, and physical removal remain before Step 14 can close.

## Enrolled-finger identification

The same runner then performed native libfprint identification with the one
stored print as its gallery. The user touched the Linux-enrolled finger and
libfprint returned `result: "match"` and `success: true`. The operation did not
write storage or expose the matched template identifier.

The private mode-`0600` capture is
`captures/verimark-libfprint-identify-match.pcap`, size 314141, SHA-256
`2d630493f4e3944ca7e29fcfc3db0ba3dd47d94c1cf5a9bb6daca5bc9273b75a`.
Its 26 Tudor command/response pairs pass all endpoint-zero framing checks.
Three seven-byte endpoint-`0x83` events completed successfully, and the
encrypted identify response is 206 bytes—the positive-result shape already
confirmed by Windows and the standalone Linux proof. TLS then closed with an
encrypted alert, with no unknown USB record.

Discovery/list and positive identification are complete. Deliberate
non-match, cancellation recovery, and physical removal remain before Step 14
can close.

## Deliberate non-match

The user repeated native libfprint identification with a different,
never-enrolled finger. The runner returned `result: "nonmatch"` and
`success: true`, preserving non-match as a normal negative biometric result
rather than a transport failure.

The private mode-`0600` capture is
`captures/verimark-libfprint-identify-nonmatch.pcap`, size 183922, SHA-256
`51d607637e9dfb2df993ee615fab995559adb75711ad2f7d9314e6b83286b180`.
Its 26 Tudor command/response pairs pass all framing checks. Three seven-byte
endpoint-`0x83` events completed successfully and the encrypted identify
response has the established 31-byte non-match shape. TLS closed normally and
no unknown USB record appeared.

Discovery/list, positive identification, and deliberate non-match are
complete. Cancellation recovery and physical removal remain before Step 14
can close.

## Cancellation and same-session recovery

The smoke runner started identification with no finger present, cancelled it
after 1.2 seconds, waited for the driver's asynchronous cleanup state machine,
and immediately started another identification without closing or reopening
the device. The cancellation was observed and the subsequent enrolled-finger
touch returned match, so the same TLS/device session remained usable.

The private mode-`0600` capture is
`captures/verimark-libfprint-cancel-recover.pcap`, size 328359, SHA-256
`2eb09fd3084e36dad75fc6bb637160156af90000e90ef8c3f62f6b7005eedd7e`.
Its 33 Tudor command/response pairs pass all framing checks. One pending
endpoint-`0x83` wait was cancelled with `ENOENT`; later fingerprint events
completed normally, and the recovery identify response has the 206-byte match
shape. TLS remained active between attempts and closed normally only after
the recovery match. No unknown USB record appeared.

## Physical removal

The smoke runner started identification and the reader was physically
unplugged without a finger touch. The active operation returned the USB
no-device condition, which the runner classified as an observed removal and
reported with `removal_observed: true` and `success: true`.

The private mode-`0600` capture is
`captures/verimark-libfprint-remove.pcap`, size 339027, SHA-256
`0c60a6c88f1614d6a5fae224487ca460974be80b4450373d92be8bd4977a418f`.
All 19 Tudor command/response pairs completed before unplug and pass the
endpoint-zero padding, wire-length, and `wValue` checks. One seven-byte
endpoint-`0x83` event completed normally; the pending event transfer then
ended at physical removal. No TLS close alert is expected after USB power is
gone, and no unknown USB record appeared.

The first removal run also exposed a test-runner teardown warning: it released
an open libfprint object after removal. The runner now invokes libfprint close
and accepts its documented removed-device result, which still marks the object
closed. The rebuilt integration passes all available tests: 3 passed, 0
failed, and 26 hardware-dependent tests skipped as expected.

## Post-removal reconnect

After reconnect, sysfs again showed physical interface 0 owned by `usbhid`
and physical interface 1 unbound. A fresh native libfprint process reused the
saved pairing, listed the existing template, and matched the enrolled finger.
The runner reported `result: "match"` and `success: true` without teardown
warnings.

The private mode-`0600` capture is
`captures/verimark-libfprint-reconnect-match.pcap`, size 198371, SHA-256
`cb757b071d2e22acf5f536d1a49ad786304feb3bade288cf074bb010d80fde13`.
Its 26 Tudor command/response pairs pass every endpoint-zero framing check.
Three seven-byte endpoint-`0x83` events completed successfully, TLS closed
with an encrypted alert, and no unknown USB record appeared.

Discovery/list, positive and negative identification, cancellation recovery,
physical removal, and reconnect recovery are complete. Native libfprint
enrollment remains before Step 14 can close.

## Native enrollment

After an exact enrollment approval token was supplied, the smoke runner
created a right-little-finger print with non-sensitive test metadata and
started the public `fp_device_enroll` API. Seven samples were accepted and two
redundant scans were retried. The driver committed one additional
device-stored template, finished enrollment, and closed the session. The
runner reported `enrollment_committed: true` and `success: true`; it did not
delete, overwrite, enumerate by identifier, or format any existing template.

The private mode-`0600` capture is
`captures/verimark-libfprint-enroll.pcap`, size 435779, SHA-256
`36ec8c13687f33b3a6e176c5d12b3994eb929b8c3153fb37abcc0b61d5944023`.
All 110 Tudor command/response pairs pass the endpoint-zero framing checks.
Twenty-eight endpoint-`0x83` events completed successfully, TLS closed with an
encrypted alert, and no unknown transfer appeared. The capture also includes
HID endpoint traffic from the separately visible `sudo` FIDO authentication
before the smoke runner opened libfprint; the biometric driver neither claims
nor detaches that interface.

Both standalone and native enrollment completed after seven accepted samples,
so the Kensington device now reports seven enrollment stages instead of the
inherited Synaptics value of ten. The fixed-width sensor user-ID handling was
also changed to bounded, zero-padded copying before this write test. The build
and available suite pass with 3 tests passed, 0 failed, and 26 expected skips.

## Direct verification of the native enrollment

With two prints now stored, the runner selected the unique
right-little-finger reference without exposing its device identifier. One
touch of that finger returned `result: "match"` and `success: true` through
the public `fp_device_verify` API. The private mode-`0600` capture is
`captures/verimark-libfprint-verify-new-right-little.pcap`, size 178485,
SHA-256
`b67923b9bd01bc91a67d994036bf008bd91af6d73ed165f06d34ab297a1f3bf5`.

Step 14 is complete: build, discovery, listing, enrollment, selected-print
verification, identification match/non-match, cancellation recovery, physical
removal, and reconnect recovery all passed. No further private smoke tests are
required for system integration.
