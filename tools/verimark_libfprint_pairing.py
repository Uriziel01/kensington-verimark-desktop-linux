#!/usr/bin/env python3
"""Convert the private VeriMark pairing bundle to libfprint persistent data.

The default mode is a no-file-access dry run. Conversion is host-only: it does
not open USB or alter the reader. The output contains a private key and must
remain root-owned mode 0600.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from gi.repository import GLib

from verimark_pair import PairingError, SensorCertificate, public_keys_equal


APPROVAL_TOKEN = "IMPORT_EXISTING_PAIRING_FOR_LIBFPRINT"
DEFAULT_PAIRING = Path("/var/lib/fprint/verimark/047d-00f2/pairing.bin")
DEFAULT_OUTPUT = Path(
    "/var/lib/fprint/verimark/047d-00f2/libfprint-persistent.bin"
)
PRIVATE_SCALAR_SIZE = 68
CERTIFICATE_SIZE = 400
BUNDLE_SIZE = PRIVATE_SCALAR_SIZE + 2 * CERTIFICATE_SIZE
DRIVER = "synatlsmoc"
DEVICE_ID = "0"


class LibfprintPairingError(PairingError):
    pass


def serialize_pairing_bundle(bundle: bytes) -> bytes:
    if len(bundle) != BUNDLE_SIZE:
        raise LibfprintPairingError(
            f"pairing bundle is {len(bundle)} bytes, expected {BUNDLE_SIZE}"
        )

    scalar_raw = bundle[:PRIVATE_SCALAR_SIZE]
    if any(scalar_raw[32:]):
        raise LibfprintPairingError("P-256 private scalar has non-zero extension bytes")
    scalar = int.from_bytes(scalar_raw, "little")
    if scalar == 0:
        raise LibfprintPairingError("P-256 private scalar is zero")

    try:
        private_key = ec.derive_private_key(scalar, ec.SECP256R1())
    except ValueError as error:
        raise LibfprintPairingError("P-256 private scalar is invalid") from error

    host_raw = bundle[PRIVATE_SCALAR_SIZE : PRIVATE_SCALAR_SIZE + CERTIFICATE_SIZE]
    sensor_raw = bundle[PRIVATE_SCALAR_SIZE + CERTIFICATE_SIZE :]
    host = SensorCertificate.parse(host_raw)
    SensorCertificate.parse(sensor_raw)
    if not public_keys_equal(host.public_key, private_key.public_key()):
        raise LibfprintPairingError(
            "host certificate does not match the pairing private key"
        )

    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")

    driver_data = GLib.Variant(
        "(ayays)", (list(host_raw), list(sensor_raw), private_pem)
    )
    persistent = GLib.Variant("(issv)", (1, DRIVER, DEVICE_ID, driver_data))
    return bytes(persistent.get_data_as_bytes().get_data())


def secure_convert(source: Path, output: Path, *, require_root: bool = True) -> dict[str, object]:
    if require_root and os.geteuid() != 0:
        raise LibfprintPairingError("conversion must run as root for private storage")
    if not source.is_absolute() or not output.is_absolute():
        raise LibfprintPairingError("pairing and output paths must be absolute")
    if source.is_symlink() or output.is_symlink():
        raise LibfprintPairingError("refusing a symlinked pairing or output path")

    source_info = source.stat()
    if not stat.S_ISREG(source_info.st_mode):
        raise LibfprintPairingError("pairing source is not a regular file")
    if stat.S_IMODE(source_info.st_mode) != 0o600:
        raise LibfprintPairingError("pairing source must be mode 0600")
    if source_info.st_uid != os.geteuid():
        raise LibfprintPairingError("pairing source has an unexpected owner")
    if output.exists():
        raise LibfprintPairingError("output already exists; refusing to overwrite it")

    serialized = serialize_pairing_bundle(source.read_bytes())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(output, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as destination:
            destination.write(serialized)
            destination.flush()
            os.fsync(destination.fileno())
    finally:
        os.close(descriptor)

    if stat.S_IMODE(output.stat().st_mode) != 0o600:
        raise LibfprintPairingError("persistent-data output is not mode 0600")
    return {
        "success": True,
        "usb_opened": False,
        "reader_state_changed": False,
        "source": str(source),
        "output": str(output),
        "output_mode": "0600",
        "output_size": len(serialized),
        "pairing_material_logged": False,
        "libfprint_driver": DRIVER,
        "libfprint_device_id": DEVICE_ID,
    }


def dry_run() -> dict[str, object]:
    return {
        "dry_run": True,
        "usb_opened": False,
        "reader_state_changed": False,
        "input_format": "68-byte little-endian P-256 scalar plus two 400-byte certificates",
        "output_format": "libfprint (issv) persistent-data variant",
        "contains_private_key": True,
        "required_mode": "0600",
        "approval_token": APPROVAL_TOKEN,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--convert", action="store_true")
    parser.add_argument("--approval-token")
    parser.add_argument("--pairing-file", type=Path, default=DEFAULT_PAIRING)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    if not args.convert:
        print(json.dumps(dry_run(), indent=2, sort_keys=True))
        return 0
    if args.approval_token != APPROVAL_TOKEN:
        parser.error(f"--approval-token must be {APPROVAL_TOKEN}")

    try:
        report = secure_convert(args.pairing_file, args.output)
    except (LibfprintPairingError, OSError, ValueError) as error:
        print(
            json.dumps(
                {
                    "success": False,
                    "usb_opened": False,
                    "reader_state_changed": False,
                    "pairing_material_logged": False,
                    "error": str(error),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 1

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
