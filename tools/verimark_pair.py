#!/usr/bin/env python3
"""Create one explicitly approved Linux pairing for Kensington 047d:00f2.

Dry-run is the default.  Live mode is deliberately narrow: it claims only
physical MI_01, clears a capture-confirmed stale TLS session with GET_VERSION
when necessary, reads the sensor version, sends PAIR exactly once, verifies
the returned certificates, and stores the pairing data without printing it.

This prototype never resets or reconfigures the USB device, detaches a kernel
driver, touches MI_00, changes ownership, formats storage, deletes templates,
or updates firmware.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from verimark_first_query import capture_is_active
from verimark_probe import (
    BIOMETRIC_INTERFACE,
    HID_INTERFACE,
    Libusb,
    PID,
    VID,
    discover,
    topology_checks,
)


APPROVAL_TOKEN = "NEW_LINUX_PAIRING_ONCE"
DEFAULT_CAPTURE = Path("/tmp/verimark-linux-pairing.pcap")
DEFAULT_OUTPUT_DIR = Path("/var/lib/fprint/verimark/047d-00f2")
PROJECT_ROOT = Path(__file__).resolve().parent.parent
KEY_DIR = PROJECT_ROOT / "upstream/synaTudorMiS/pydrv/tudor/sensor/sensor_keys"

GET_VERSION = 0x01
PAIR = 0x93
VERSION_RESPONSE_SIZE = 38
PAIR_RESPONSE_SIZE = 802
CERTIFICATE_SIZE = 400
PRIVATE_SCALAR_SIZE = 68

HS_KEY_SHA256 = "9ef93ed2c04d3d07d6dd192d6de872078385acd59b054ec8a82e9042b3aa6c54"
SENSOR_KEY_SHA256 = {
    "10.1.tsk": "0073a7bb020cb48f91d80f583a0261fb3a636f5c6f82837b0734a55363beb299",
    "10.1-kf.tsk": "45d9be106f46857f50443d5cb30ca82173b12534f6bec28e854d383fccf6ec4e",
}


class PairingError(RuntimeError):
    pass


class UsbTimeout(PairingError):
    pass


class Transport(Protocol):
    transfer_count: int
    pair_attempts: int

    def remote_tls_status(self) -> bool: ...

    def send_command(self, command: bytes, response_size: int) -> bytes: ...


@dataclass(frozen=True)
class SensorVersion:
    fw_build: int
    fw_major: int
    fw_minor: int
    product_id: int
    advanced_security: bool
    key_flag: bool
    provision_state: int

    def redacted(self) -> dict[str, object]:
        return {
            "firmware": f"{self.fw_major}.{self.fw_minor}.{self.fw_build}",
            "product_id": self.product_id,
            "advanced_security": self.advanced_security,
            "key_flag": self.key_flag,
            "provision_state": self.provision_state,
        }


@dataclass(frozen=True)
class SensorCertificate:
    cert_type: int
    public_key: ec.EllipticCurvePublicKey
    signature: bytes

    @staticmethod
    def create_host(
        public_key: ec.EllipticCurvePublicKey,
        hs_key: ec.EllipticCurvePrivateKey,
    ) -> "SensorCertificate":
        unsigned = SensorCertificate(0, public_key, b"")
        signature = hs_key.sign(unsigned.signing_bytes(), ec.ECDSA(hashes.SHA256()))
        return SensorCertificate(0, public_key, signature)

    @staticmethod
    def parse(data: bytes) -> "SensorCertificate":
        if len(data) != CERTIFICATE_SIZE:
            raise PairingError(f"certificate length is {len(data)}, expected {CERTIFICATE_SIZE}")
        magic, curve, x_raw, y_raw, cert_type, signature_size, signature = struct.unpack(
            "<HH68s68sxBH256s", data
        )
        if magic != 0x5F3F or curve != 23:
            raise PairingError("unsupported certificate header")
        if signature_size == 0 or signature_size > len(signature):
            raise PairingError("certificate signature length is invalid")
        try:
            public_key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x_raw, "little"),
                int.from_bytes(y_raw, "little"),
                ec.SECP256R1(),
            ).public_key()
        except ValueError as error:
            raise PairingError("certificate contains an invalid P-256 public key") from error
        return SensorCertificate(cert_type, public_key, signature[:signature_size])

    def signing_bytes(self) -> bytes:
        if not isinstance(self.public_key.curve, ec.SECP256R1):
            raise PairingError("only P-256 certificates are supported")
        numbers = self.public_key.public_numbers()
        return struct.pack(
            "<HH68s68sxB",
            0x5F3F,
            23,
            numbers.x.to_bytes(68, "little"),
            numbers.y.to_bytes(68, "little"),
            self.cert_type,
        )

    def serialize(self) -> bytes:
        if len(self.signature) > 256:
            raise PairingError("certificate signature is too large")
        numbers = self.public_key.public_numbers()
        return struct.pack(
            "<HH68s68sxBH256s",
            0x5F3F,
            23,
            numbers.x.to_bytes(68, "little"),
            numbers.y.to_bytes(68, "little"),
            self.cert_type,
            len(self.signature),
            self.signature,
        )


def checked_key_file(path: Path, expected_sha256: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise PairingError(f"required key file is missing or unsafe: {path}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise PairingError(f"key file hash mismatch: {path.name}")
    return data


def load_hs_key(key_dir: Path = KEY_DIR) -> ec.EllipticCurvePrivateKey:
    data = checked_key_file(key_dir / "hskey.pem", HS_KEY_SHA256)
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise PairingError("HS key is not a P-256 private key")
    return key


def load_sensor_key(
    version: SensorVersion, key_dir: Path = KEY_DIR
) -> ec.EllipticCurvePublicKey:
    name = f"{version.fw_major}.{version.fw_minor}{'-kf' if version.key_flag else ''}.tsk"
    expected = SENSOR_KEY_SHA256.get(name)
    if expected is None:
        raise PairingError(f"no pinned sensor signing key for firmware {name[:-4]}")
    data = checked_key_file(key_dir / name, expected)
    if len(data) < 136:
        raise PairingError("sensor signing key file is truncated")
    try:
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(data[:68], "little"),
            int.from_bytes(data[68:136], "little"),
            ec.SECP256R1(),
        ).public_key()
    except ValueError as error:
        raise PairingError("sensor signing key is not a valid P-256 point") from error


def pad_command(command: bytes) -> tuple[int, bytes]:
    if not command:
        raise PairingError("empty commands are forbidden")
    padding = (-len(command)) % 8
    return len(command) % 8, command + bytes(padding)


def parse_version(response: bytes) -> SensorVersion:
    if len(response) != VERSION_RESPONSE_SIZE:
        raise PairingError(
            f"GET_VERSION response length is {len(response)}, expected {VERSION_RESPONSE_SIZE}"
        )
    status = int.from_bytes(response[:2], "little")
    if status != 0:
        raise PairingError(f"GET_VERSION failed with status 0x{status:04x}")
    fw_build, fw_major, fw_minor, product_id, _sensor_id, flags1, flags2, provision = (
        struct.unpack("<2xxxxxIBBxbxxxx6sbbxxxxxxxxxxxB", response)
    )
    return SensorVersion(
        fw_build=fw_build,
        fw_major=fw_major,
        fw_minor=fw_minor,
        product_id=product_id,
        advanced_security=bool(flags1 & 0x01),
        key_flag=bool(flags2 & 0x20),
        provision_state=provision & 0x0F,
    )


def is_tls_alert(data: bytes) -> bool:
    if len(data) < 5 or data[0] != 21 or data[1:3] != b"\x03\x03":
        return False
    return int.from_bytes(data[3:5], "big") == len(data) - 5


def public_keys_equal(
    first: ec.EllipticCurvePublicKey, second: ec.EllipticCurvePublicKey
) -> bool:
    return first.public_numbers() == second.public_numbers()


def verify_sensor_certificate(
    certificate: SensorCertificate, sensor_key: ec.EllipticCurvePublicKey
) -> None:
    try:
        sensor_key.verify(
            certificate.signature,
            certificate.signing_bytes(),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as error:
        raise PairingError("sensor certificate signature verification failed") from error


class SecurePairingStore:
    """Root/private prototype storage compatible with SensorPairingData.load()."""

    def __init__(self, directory: Path, *, require_root: bool = True) -> None:
        self.directory = directory
        self.require_root = require_root
        self.pending_path = directory / "pairing.pending"
        self.pairing_path = directory / "pairing.bin"
        self.metadata_path = directory / "pairing.json"

    def prepare(self) -> None:
        if self.require_root and os.geteuid() != 0:
            raise PairingError("live pairing storage requires root; run the final command with sudo")
        if not self.directory.is_absolute():
            raise PairingError("pairing storage path must be absolute")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise PairingError("pairing storage path is not a real directory")
        if info.st_uid != os.geteuid():
            raise PairingError("pairing storage directory has an unexpected owner")
        os.chmod(self.directory, 0o700)
        if stat.S_IMODE(self.directory.stat().st_mode) != 0o700:
            raise PairingError("pairing storage directory is not mode 0700")
        for path in (self.pending_path, self.pairing_path, self.metadata_path):
            if path.is_symlink():
                raise PairingError(f"refusing symlink in pairing storage: {path.name}")
        if self.pairing_path.exists():
            raise PairingError("pairing.bin already exists; refusing to overwrite it")
        if self.pending_path.exists():
            raise PairingError("pairing.pending already exists; recovery review is required")

    def _exclusive_write(self, path: Path, data: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as destination:
                destination.write(data)
                destination.flush()
                os.fsync(destination.fileno())
        finally:
            os.close(descriptor)
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise PairingError(f"secret file has unsafe permissions: {path.name}")

    def save_pending(
        self, private_key: ec.EllipticCurvePrivateKey, requested_host_cert: bytes
    ) -> None:
        scalar = private_key.private_numbers().private_value.to_bytes(
            PRIVATE_SCALAR_SIZE, "little"
        )
        self._exclusive_write(self.pending_path, scalar + requested_host_cert)
        self._fsync_directory()

    def save_complete(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        host_cert: bytes,
        sensor_cert: bytes,
        metadata: dict[str, object],
    ) -> None:
        scalar = private_key.private_numbers().private_value.to_bytes(
            PRIVATE_SCALAR_SIZE, "little"
        )
        pairing_data = scalar + host_cert + sensor_cert
        if len(pairing_data) != 868:
            raise PairingError("internal pairing bundle length error")
        self._exclusive_write(self.pairing_path, pairing_data)
        metadata_bytes = (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode()
        self._exclusive_write(self.metadata_path, metadata_bytes)
        self._fsync_directory()
        self.pending_path.unlink()
        self._fsync_directory()

    def _fsync_directory(self) -> None:
        descriptor = os.open(self.directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class LibusbPairingTransport:
    def __init__(self) -> None:
        self.usb = Libusb()
        self.usb.library.libusb_control_transfer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.c_uint8,
            ctypes.c_uint16,
            ctypes.c_uint16,
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_uint16,
            ctypes.c_uint,
        ]
        self.usb.library.libusb_control_transfer.restype = ctypes.c_int
        self.usb.library.libusb_interrupt_transfer.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ubyte,
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
        ]
        self.usb.library.libusb_interrupt_transfer.restype = ctypes.c_int
        self.context = ctypes.c_void_p()
        self.handle: int | None = None
        self.claimed = False
        self.transfer_count = 0
        self.pair_attempts = 0
        self.hid_kernel_active_after: int | None = None

    def __enter__(self) -> "LibusbPairingTransport":
        devices = discover()
        if len(devices) != 1:
            raise PairingError(f"expected exactly one VeriMark reader, found {len(devices)}")
        checks = topology_checks(devices[0])
        if not all(checks.values()):
            raise PairingError("USB topology safety checks failed")
        status = self.usb.library.libusb_init(ctypes.byref(self.context))
        if status != 0:
            raise PairingError(self.usb.error_name(status))
        self.handle = self.usb.library.libusb_open_device_with_vid_pid(
            self.context, VID, PID
        )
        if not self.handle:
            self.usb.library.libusb_exit(self.context)
            raise PairingError("device could not be opened; check permissions")
        hid_active = self.usb.library.libusb_kernel_driver_active(
            self.handle, HID_INTERFACE
        )
        biometric_active = self.usb.library.libusb_kernel_driver_active(
            self.handle, BIOMETRIC_INTERFACE
        )
        if hid_active != 1 or biometric_active == 1:
            self.close()
            raise PairingError("unsafe kernel-driver state; no transfer was sent")
        claim_status = self.usb.library.libusb_claim_interface(
            self.handle, BIOMETRIC_INTERFACE
        )
        if claim_status != 0:
            self.close()
            raise PairingError(self.usb.error_name(claim_status))
        self.claimed = True
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()

    def close(self) -> None:
        release_error: str | None = None
        if self.claimed and self.handle:
            release = self.usb.library.libusb_release_interface(
                self.handle, BIOMETRIC_INTERFACE
            )
            self.claimed = False
            if release != 0:
                release_error = f"failed to release MI_01: {self.usb.error_name(release)}"
        if self.handle:
            self.hid_kernel_active_after = self.usb.library.libusb_kernel_driver_active(
                self.handle, HID_INTERFACE
            )
            self.usb.library.libusb_close(self.handle)
            self.handle = None
        if self.context:
            self.usb.library.libusb_exit(self.context)
            self.context = ctypes.c_void_p()
        if release_error is not None:
            raise PairingError(release_error)

    def _control_in(self, request: int, length: int) -> bytes:
        if not self.handle or not self.claimed:
            raise PairingError("MI_01 is not claimed")
        buffer = (ctypes.c_ubyte * length)()
        self.transfer_count += 1
        result = self.usb.library.libusb_control_transfer(
            self.handle, 0xC0, request, 0, 0, buffer, length, 4000
        )
        if result < 0:
            raise PairingError(
                f"control IN 0x{request:02x} failed: {self.usb.error_name(result)}"
            )
        return bytes(buffer[:result])

    def _control_out(self, request: int, value: int, data: bytes) -> None:
        if not self.handle or not self.claimed:
            raise PairingError("MI_01 is not claimed")
        buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        self.transfer_count += 1
        result = self.usb.library.libusb_control_transfer(
            self.handle, 0x40, request, value, 0, buffer, len(data), 4000
        )
        if result < 0:
            raise PairingError(
                f"control OUT 0x{request:02x} failed: {self.usb.error_name(result)}"
            )
        if result != len(data):
            raise PairingError(f"short control OUT: wrote {result} of {len(data)} bytes")

    def remote_tls_status(self) -> bool:
        response = self._control_in(0x14, 2)
        if len(response) != 2:
            raise PairingError("short remote TLS status response")
        return response[0] != 0

    def send_command(self, command: bytes, response_size: int) -> bytes:
        value, wire = pad_command(command)
        if command[0] == PAIR:
            self.pair_attempts += 1
            if self.pair_attempts != 1:
                raise PairingError("PAIR may be attempted only once")
        self._control_out(0x16, value, wire)
        return self._control_in(0x17, response_size)

    def interrupt_in(
        self, endpoint: int = 0x83, length: int = 8, timeout_ms: int = 1000
    ) -> bytes:
        if not self.handle or not self.claimed:
            raise PairingError("MI_01 is not claimed")
        if endpoint != 0x83 or length != 8:
            raise PairingError("only the capture-confirmed MI_01 event read is allowed")
        buffer = (ctypes.c_ubyte * length)()
        transferred = ctypes.c_int()
        self.transfer_count += 1
        result = self.usb.library.libusb_interrupt_transfer(
            self.handle,
            endpoint,
            buffer,
            length,
            ctypes.byref(transferred),
            timeout_ms,
        )
        if result == -7:
            raise UsbTimeout("MI_01 event read timed out")
        if result != 0:
            raise PairingError(f"interrupt IN failed: {self.usb.error_name(result)}")
        if transferred.value <= 0 or transferred.value > length:
            raise PairingError("MI_01 returned an invalid event length")
        return bytes(buffer[: transferred.value])


def pair_once(
    transport: Transport,
    store: SecurePairingStore,
    *,
    hs_key: ec.EllipticCurvePrivateKey,
    sensor_key_loader: Callable[[SensorVersion], ec.EllipticCurvePublicKey],
    before_pair: Callable[[], None] = lambda: None,
) -> dict[str, object]:
    """Run the bounded protocol sequence. Tests inject a fake transport."""

    initial_tls = transport.remote_tls_status()
    stale_session_cleared = False
    if initial_tls:
        alert = transport.send_command(bytes([GET_VERSION]), VERSION_RESPONSE_SIZE)
        if not is_tls_alert(alert):
            raise PairingError("stale-session clearance did not return the captured TLS alert shape")
        if transport.remote_tls_status():
            raise PairingError("sensor TLS session remained active after stale-session clearance")
        stale_session_cleared = True

    version = parse_version(
        transport.send_command(bytes([GET_VERSION]), VERSION_RESPONSE_SIZE)
    )
    if version.product_id in (ord("B"), ord("C")):
        raise PairingError("sensor is in bootloader mode")
    if version.provision_state != 3:
        raise PairingError("sensor is not in the provisioned state required for pairing")
    if not version.advanced_security:
        raise PairingError("sensor does not report advanced security")

    sensor_key = sensor_key_loader(version)
    private_key = ec.generate_private_key(ec.SECP256R1())
    requested_cert = SensorCertificate.create_host(private_key.public_key(), hs_key)
    requested_bytes = requested_cert.serialize()
    store.prepare()
    store.save_pending(private_key, requested_bytes)

    before_pair()
    response = transport.send_command(bytes([PAIR]) + requested_bytes, PAIR_RESPONSE_SIZE)
    if len(response) != PAIR_RESPONSE_SIZE:
        raise PairingError(
            f"PAIR response length is {len(response)}, expected {PAIR_RESPONSE_SIZE}"
        )
    status = int.from_bytes(response[:2], "little")
    if status != 0:
        raise PairingError(f"PAIR failed with status 0x{status:04x}")
    host_bytes = response[2:402]
    sensor_bytes = response[402:802]
    host_cert = SensorCertificate.parse(host_bytes)
    sensor_cert = SensorCertificate.parse(sensor_bytes)
    if not public_keys_equal(host_cert.public_key, private_key.public_key()):
        raise PairingError("returned host certificate does not match the generated private key")
    verify_sensor_certificate(sensor_cert, sensor_key)

    metadata: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "firmware": version.redacted(),
        "host_certificate_sha256": hashlib.sha256(host_bytes).hexdigest(),
        "sensor_certificate_sha256": hashlib.sha256(sensor_bytes).hexdigest(),
        "format": "68-byte little-endian P-256 scalar + 400-byte host certificate + 400-byte sensor certificate",
        "storage_security": "root-owned prototype file, mode 0600; encryption or TPM sealing still required for production",
    }
    store.save_complete(private_key, host_bytes, sensor_bytes, metadata)
    final_tls = transport.remote_tls_status()
    return {
        "success": True,
        "sensor": version.redacted(),
        "initial_remote_tls_established": initial_tls,
        "stale_session_cleared": stale_session_cleared,
        "final_remote_tls_established": final_tls,
        "pair_attempts": transport.pair_attempts,
        "transfer_count": transport.transfer_count,
        "pairing_file": str(store.pairing_path),
        "pairing_file_mode": "0600",
        "pairing_material_logged": False,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
        "ownership_reset": False,
        "storage_formatted": False,
        "templates_deleted": False,
        "firmware_changed": False,
    }


def dry_run_report() -> dict[str, object]:
    pair_value, pair_wire = pad_command(bytes([PAIR]) + bytes(CERTIFICATE_SIZE))
    return {
        "dry_run": True,
        "usb_opened": False,
        "risk": "replaces the sensor pairing and may invalidate Windows Hello and stored fingerprints",
        "bounded_sequence": [
            "claim physical MI_01 while requiring MI_00/usbhid to remain active",
            "read c0/14 TLS status",
            "if active, send capture-confirmed GET_VERSION/TLS-alert clearance once",
            "read and validate GET_VERSION",
            "securely persist pending private material",
            "send PAIR once and read exactly one response",
            "verify returned host-key consistency and sensor certificate",
            "atomically persist pairing.bin mode 0600",
            "release MI_01 and re-check MI_00",
        ],
        "pair_frame": {
            "logical_length": 1 + CERTIFICATE_SIZE,
            "wire_length": len(pair_wire),
            "bmRequestType": "0x40",
            "bRequest": "0x16",
            "wValue": f"0x{pair_value:04x}",
            "wIndex": "0x0000",
            "response_bmRequestType": "0xc0",
            "response_bRequest": "0x17",
            "response_wLength": PAIR_RESPONSE_SIZE,
        },
        "forbidden_operations": [
            "USB reset",
            "set_configuration",
            "kernel-driver detach",
            "MI_00 transfer",
            "ownership reset",
            "storage format",
            "template deletion",
            "firmware update",
        ],
        "live_requirements": {
            "root": True,
            "active_private_usbmon_capture": str(DEFAULT_CAPTURE),
            "flags": [
                "--execute-new-pairing",
                "--accept-windows-loss",
                f"--approval-token {APPROVAL_TOKEN}",
            ],
        },
    }


def execute_live(capture_file: Path, output_dir: Path) -> tuple[dict[str, object], bool]:
    report: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "capture_file": str(capture_file),
        "capture_active_before_usb": capture_is_active(capture_file),
        "pair_attempts": 0,
        "pairing_material_logged": False,
    }
    if not report["capture_active_before_usb"]:
        report["error"] = "the requested tcpdump capture is not active"
        return report, False

    store = SecurePairingStore(output_dir)
    transport: LibusbPairingTransport | None = None
    try:
        hs_key = load_hs_key()

        def require_capture_before_pair() -> None:
            if not capture_is_active(capture_file):
                raise PairingError("tcpdump stopped before PAIR; pairing was not attempted")

        with LibusbPairingTransport() as transport:
            result = pair_once(
                transport,
                store,
                hs_key=hs_key,
                sensor_key_loader=load_sensor_key,
                before_pair=require_capture_before_pair,
            )
            report.update(result)
        report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        if transport.hid_kernel_active_after != 1:
            raise PairingError("MI_00 was not kernel-owned after pairing")
        report["capture_active_after_pair"] = capture_is_active(capture_file)
        return report, True
    except (PairingError, OSError, ValueError) as error:
        if transport is not None:
            report["pair_attempts"] = transport.pair_attempts
            report["transfer_count"] = transport.transfer_count
            report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        report["error"] = str(error)
        report["success"] = False
        return report, False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute-new-pairing", action="store_true")
    parser.add_argument("--accept-windows-loss", action="store_true")
    parser.add_argument("--approval-token")
    parser.add_argument("--capture-file", type=Path, default=DEFAULT_CAPTURE)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    if not args.execute_new_pairing:
        print(json.dumps(dry_run_report(), indent=2, sort_keys=True))
        return 0
    if not args.accept_windows_loss:
        parser.error("--accept-windows-loss is required for Option B")
    if args.approval_token != APPROVAL_TOKEN:
        parser.error(f"--approval-token must be {APPROVAL_TOKEN}")
    if os.geteuid() != 0:
        parser.error("live pairing must run as root so the pairing file is root-owned")

    report, success = execute_live(args.capture_file, args.output_dir)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
