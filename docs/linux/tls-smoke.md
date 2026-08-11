# One-shot TLS session smoke test

## Purpose

This test proves that the new Linux pairing can authenticate a native Tudor
TLS 1.2 session over the Kensington endpoint-zero transport. It establishes
one session and immediately sends an authenticated `close_notify`, leaving the
sensor session inactive.

It performs no biometric command. Pairing, stale-session `GET_VERSION`, USB
reset, configuration changes, kernel-driver detach, ownership changes, storage
format, enrollment, template deletion, and firmware operations are rejected.

## Offline validation

`tools/verimark_tls_smoke.py` uses the clean pinned `synaTudorMiS` revision
`5452637c1f67fb35b859571ffd5b594f9225d08f`. The communication facade accepts
only Tudor `TLS_DATA` (`0x44`) and TLS record content types; all plaintext or
application commands are blocked.

The generated ClientHello is TLS 1.2, uses a seven-byte session ID, and offers
the two cipher suites implemented by the upstream state machine, including
the capture-selected `0xc02e`. Its 72-byte TLS record becomes a 76-byte Tudor
logical frame and an 80-byte endpoint-zero wire frame with `wValue=4`.

## Live procedure

In terminal A:

```text
sudo modprobe usbmon
sudo tcpdump -i usbmon1 -w /tmp/verimark-linux-tls-smoke.pcap
```

Leave it running. In terminal B, from the project root:

```text
sudo python3 tools/verimark_tls_smoke.py \
  --execute-session-smoke \
  --approval-token ESTABLISH_AND_CLOSE_TLS_ONCE \
  --capture-file /tmp/verimark-linux-tls-smoke.pcap
```

Stop tcpdump after the command exits. Do not retry automatically on an error;
preserve the JSON and capture for state review.

The expected result reports `success: true`, `session_established: true`,
`close_attempts: 1`, `final_remote_tls_established: false`, `pair_attempts: 0`,
and `hid_kernel_active_after: 1`.

## Recorded result

The approved run succeeded on 2026-08-11. The private capture is
`captures/verimark-linux-tls-smoke.pcap`, mode `0600`, size 502990, SHA-256
`98d21629d40dd4dc699572d0475e775a0cb5f421802304e5a19ae1fb81dd494d`.

Offline decoding confirms exactly ten vendor transfers:

1. tool preflight reports remote TLS inactive;
2. the Tudor state machine independently confirms it inactive;
3. a 72-byte ClientHello record is sent as a 76-byte logical / 80-byte wire
   `TLS_DATA` frame with `wValue=4`;
4. the sensor returns its 66-byte plaintext handshake flight;
5. the client sends the 616-byte certificate/key-exchange/Finished flight;
6. the sensor returns the 51-byte ChangeCipherSpec/Finished flight;
7. the state machine confirms remote TLS active;
8. the client sends a 31-byte logical / 32-byte wire encrypted close alert;
9. the sensor returns a 31-byte encrypted close alert;
10. the tool confirms remote TLS inactive.

Every `0x16` frame has capture-confirmed zero padding. No `PAIR`, plaintext
Tudor application command, reset, configuration, detach, storage, enrollment,
template, ownership, or firmware request occurred. `MI_00` remained owned by
`usbhid` and was simultaneously usable for the host's sudo FIDO prompt.
