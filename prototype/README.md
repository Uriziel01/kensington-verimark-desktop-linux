# Kensington endpoint-zero transport prototype

This directory contains the Step 09 offline transport boundary and Step 12
session-framing boundary for Kensington VeriMark `047d:00f2`. The transport
and framing code is dependency-free C so the interface can later be adapted
to `FpiUsbTransfer` without bringing a second runtime into libfprint. The
separate cryptographic known-answer test links OpenSSL, matching the library
already used by the native Tudor TLS implementation.

The backend fixes the physical biometric interface at `MI_01`, represents
endpoint-zero controls explicitly, and exposes seven-byte interrupt reads on
`0x83`. USB I/O is supplied through a callback; this prototype ships only a
mock replay callback and never opens a USB device.

Run:

```text
make -C prototype test
```

## Policy model

`VM_MODE_OFFLINE_REPLAY` accepts only setup shapes observed in the three
Windows captures. `VM_MODE_LIVE_READ_ONLY` is narrower: it permits only the
capture-confirmed remote TLS/session-status control read (`0xc0/0x14`, two
bytes) and seven-byte endpoint `0x83` reads. It rejects the opaque
`0x16/0x17/0x19/0x1a/0x1b` families.

Pairing, unpairing, provisioning, persistent writes/formats, enrollment,
template deletion, reset, firmware, ownership, and sensor-configuration
operations are represented explicitly and always fail with
`VM_ERR_POLICY`. Future steps must not weaken that rule without their own
checkpoint.

`kensington_session.c` builds frames but cannot submit them. It validates TLS
1.2 record boundaries, adds Tudor's four-byte `TLS_DATA` prefix during the
handshake, removes that prefix after establishment, and applies the
capture-confirmed eight-byte zero-padding rule. Its state policy refuses to
pair automatically, rejects insecure pairing-key storage, and requires manual
recovery whenever host and sensor TLS state disagree.

## Replay and logging

The redacted fixture contains only control fields and lengths from the
captures. The mock creates synthetic response/event bytes at runtime. Logs
receive `VmLogRecord`, which has no payload pointer or payload field.

The two command OUT fixture entries model consecutive capture-preserved
frames. The transport validates each recorded transfer boundary independently;
the session builder now supplies the separately proven padding rule.

The test target also runs a NIST AES-256-GCM encrypt/decrypt known-answer
vector and confirms that authentication fails after tag corruption. No real
pairing key or capture payload is used by any test.
