# Standalone cancellation and reconnect tests

Step 13 has completed enrollment, positive/negative fingerprint proof,
controlled cancellation recovery, and physical cold-reconnect persistence.
The saved pairing and Linux-enrolled sensor template both survived reconnect,
while kernel-owned `MI_00` recovered independently.

## Cancellation procedure

In terminal A:

```text
sudo tcpdump -i usbmon1 -w /tmp/verimark-linux-verify-cancel.pcap
```

In terminal B:

```text
sudo python3 tools/verimark_verify.py \
  --execute-verification \
  --expect match \
  --approval-token VERIFY_EXISTING_TEMPLATE_ONCE \
  --capture-file /tmp/verimark-linux-verify-cancel.pcap
```

When `Now touch the fingerprint reader once.` appears, do not touch it. Wait
one or two seconds, then press Ctrl-C once. The expected JSON is a controlled
failure with `error: "verification cancelled by user"`, no `0x99` identify,
event/frame cleanup commands, one TLS close, final remote TLS inactive, and
`hid_kernel_active_after: 1`.

Stop tcpdump after the JSON appears. Do not rerun on unexpected output.

## Recorded cancellation result

The approved cancellation run on 2026-08-11 behaved as designed. Ctrl-C while
waiting for a fingerprint produced `verification cancelled by user`; the tool
reported one frame acquire (`0x80`), one frame finish (`0x81`), and three event
configuration (`0x86`) commands. It sent no event-read (`0x87`) or identify
(`0x99`) command. Cleanup completed one event disable and one frame finish,
then sent an authenticated TLS close. Final remote TLS was inactive and
`MI_00` remained owned by `usbhid`.

The private mode-`0600` capture is
`captures/verimark-linux-verify-cancel.pcap`, size 263663, SHA-256
`03aa61852a6d59d289f5d4a5adc20579926b6b925a53755a653667dd8c3065fb`.
Its eight command/response pairs pass the endpoint-zero framing checks. All
seven submitted `0x83` waits were cancelled with `ENOENT`; none returned a
biometric event. No unknown USB record or unexpected vendor setup appears.

## Cold reconnect procedure

Unplug the reader for five seconds and plug it back in. Re-run
`tools/verimark_probe.py` to discover its bus/address, then run one normal
enrolled-finger match under a fresh capture. Success proves that the saved
pairing and sensor template survive reconnect and that cancellation did not
leave stale host or device state.

## Recorded cold-reconnect result

The reader was unplugged for five seconds and reconnected on USB bus 1. Its
device address changed from 22 to 23. The read-only topology probe confirmed
that physical `MI_00` was again owned by `usbhid`, physical `MI_01` was
unbound, endpoint `0x83` was present, and no vendor request, reset,
configuration change, or driver detach occurred.

A fresh verification using the Linux-enrolled finger then returned
`actual_result: "match"` and `success: true`. It reused the saved pairing,
performed no pairing or enrollment operation, completed event/frame cleanup,
closed TLS, and left `MI_00` kernel-owned.

The private mode-`0600` capture is
`captures/verimark-linux-verify-cold-reconnect-match.pcap`, size 281971,
SHA-256
`05b0d4636aa9e48844a68c816261c2437961026541cc8366413de70d0f106a73`.
Its eleven command/response pairs pass every endpoint-zero framing check. Two
bounded interrupt timeouts preceded two successful seven-byte fingerprint
events, the encrypted positive identify response was 206 bytes, and no
unknown USB record appeared. This completes Step 13's standalone recovery
proof.
