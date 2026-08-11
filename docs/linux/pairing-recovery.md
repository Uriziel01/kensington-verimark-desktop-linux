# Pairing and Windows recovery plan

This is a recovery design, not an instruction to change the reader. The
reader is currently paired for the working Windows 11 VM, and Windows
verification is the known-good baseline.

## Preserve the baseline first

Before any pairing-sensitive action:

1. Return the USB reader to the VM and confirm one match and one deliberate
   non-match.
2. Power the VM off and make a complete, restorable snapshot or clone.
3. Keep the exported Windows driver package and its existing hashes.
4. Store any registry export, DPAPI output, certificate, or private key only
   in `private/pairing-backups/`; never paste it into chat or add it to a USB
   capture.
5. Record only hashes and success/failure metadata in project documentation.

A VM snapshot protects the Windows filesystem. It does not roll back pairing,
templates, ownership, or firmware stored inside the physical reader.

## Option A: reuse the Windows pairing

This is the lower-risk option for preserving sensor state. The first phase is
a read-only Windows registry inventory to determine the hive, value names,
DPAPI scope, and blob format. Any later decryption/export and Linux import are
separate sensitive-material checkpoints.

Success requires a matching host private key, host certificate, and sensor
certificate. Public certificate bytes from the TLS capture are insufficient.
If export fails, stop; do not convert that failure into automatic re-pairing.

Rollback is simple because the sensor is not modified: securely delete the
Linux copy, detach the device from Linux, return it to the VM, and retest the
Windows baseline.

## Option B: create a Linux pairing

This is operationally simpler but changes sensor security state. It may make
the current Windows host key invalid and can require Windows Hello fingerprint
re-enrollment. A VM snapshot alone cannot restore the reader's old pairing.

Before this option, the user must explicitly accept possible loss of Windows
verification and stored templates. The implementation must then expose a
single-purpose pairing tool with a dry-run report, private usbmon capture,
one-attempt limit, and no ownership reset, storage format, template deletion,
or firmware path.

Recovery may require returning to Windows, re-pairing there, and enrolling
fingers again. That recovery must be tested before PAM integration.

## Current stop condition

The user explicitly selected Option B and accepted possible loss of Windows
verification and stored fingerprints. The approved one-shot implementation is
documented in `new-linux-pairing.md`.

The tool may issue the exact plaintext `GET_VERSION` exchange observed in the
Windows initialization trace to clear the stale remote TLS session, but only
inside the approved one-attempt pairing run with a private capture active. It
does not generalize this into automatic recovery. If the run fails or leaves
`pairing.pending`, stop for capture and recovery review; do not retry.
