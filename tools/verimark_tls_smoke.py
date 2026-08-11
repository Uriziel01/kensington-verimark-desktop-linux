#!/usr/bin/env python3
"""Establish and cleanly close one Tudor TLS session on VeriMark 047d:00f2.

The tool consumes the root-owned pairing created by verimark_pair.py and uses
the pinned synaTudorMiS Python TLS implementation through the Kensington
endpoint-zero transport. Dry-run is the default. Live mode requires an active
private usbmon capture and cannot pair, reset, reconfigure, detach MI_00,
enroll, delete, format, change ownership, or update firmware.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import stat
import subprocess
import sys
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ec

from verimark_first_query import capture_is_active
from verimark_pair import (
    DEFAULT_OUTPUT_DIR,
    LibusbPairingTransport,
    PairingError,
    SensorCertificate,
    SensorVersion,
    load_sensor_key,
    public_keys_equal,
    verify_sensor_certificate,
)
from verimark_probe import PID, VID


APPROVAL_TOKEN = "ESTABLISH_AND_CLOSE_TLS_ONCE"
DEFAULT_CAPTURE = Path("/tmp/verimark-linux-tls-smoke.pcap")
PAIRING_PATH = DEFAULT_OUTPUT_DIR / "pairing.bin"
METADATA_PATH = DEFAULT_OUTPUT_DIR / "pairing.json"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
TUDOR_ROOT = PROJECT_ROOT / "upstream/synaTudorMiS"
TUDOR_PYDRV = TUDOR_ROOT / "pydrv"
PINNED_TUDOR_COMMIT = "5452637c1f67fb35b859571ffd5b594f9225d08f"


@dataclass(frozen=True)
class PairingBundle:
    private_key: ec.EllipticCurvePrivateKey
    host_certificate: SensorCertificate
    sensor_certificate: SensorCertificate
    version: SensorVersion


def _secure_regular_file(path: Path, expected_mode: int) -> bytes:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise PairingError(f"pairing input is not a regular file: {path.name}")
    if info.st_uid != 0:
        raise PairingError(f"pairing input is not root-owned: {path.name}")
    if stat.S_IMODE(info.st_mode) != expected_mode:
        raise PairingError(
            f"pairing input {path.name} is mode {stat.S_IMODE(info.st_mode):04o}, expected {expected_mode:04o}"
        )
    return path.read_bytes()


def load_pairing_bundle(
    pairing_path: Path = PAIRING_PATH,
    metadata_path: Path = METADATA_PATH,
    *,
    require_root_owner: bool = True,
) -> PairingBundle:
    if require_root_owner:
        pairing_data = _secure_regular_file(pairing_path, 0o600)
        metadata_data = _secure_regular_file(metadata_path, 0o600)
    else:
        pairing_data = pairing_path.read_bytes()
        metadata_data = metadata_path.read_bytes()
    if len(pairing_data) != 868:
        raise PairingError(f"pairing.bin length is {len(pairing_data)}, expected 868")
    try:
        metadata = json.loads(metadata_data)
        firmware = metadata["firmware"]
        firmware_numbers = str(firmware["firmware"]).split(".")
        if len(firmware_numbers) != 3:
            raise ValueError("firmware field must have three components")
        version = SensorVersion(
            fw_major=int(firmware_numbers[0]),
            fw_minor=int(firmware_numbers[1]),
            fw_build=int(firmware_numbers[2]),
            product_id=int(firmware["product_id"]),
            advanced_security=bool(firmware["advanced_security"]),
            key_flag=bool(firmware["key_flag"]),
            provision_state=int(firmware["provision_state"]),
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise PairingError("pairing metadata is malformed") from error
    if not version.advanced_security or version.provision_state != 3:
        raise PairingError("pairing metadata has an unsafe sensor state")

    scalar = int.from_bytes(pairing_data[:68], "little")
    if scalar == 0:
        raise PairingError("pairing private scalar is zero")
    try:
        private_key = ec.derive_private_key(scalar, ec.SECP256R1())
    except ValueError as error:
        raise PairingError("pairing private scalar is invalid") from error
    host_certificate = SensorCertificate.parse(pairing_data[68:468])
    sensor_certificate = SensorCertificate.parse(pairing_data[468:868])
    if not public_keys_equal(host_certificate.public_key, private_key.public_key()):
        raise PairingError("pairing host certificate does not match its private key")
    verify_sensor_certificate(sensor_certificate, load_sensor_key(version))
    return PairingBundle(
        private_key, host_certificate, sensor_certificate, version
    )


def load_pinned_tudor() -> Any:
    revision = subprocess.run(
        ["git", "-C", str(TUDOR_ROOT), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if revision != PINNED_TUDOR_COMMIT:
        raise PairingError("synaTudorMiS checkout is not at the pinned revision")
    changes = subprocess.run(
        ["git", "-C", str(TUDOR_ROOT), "status", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    if changes:
        raise PairingError("synaTudorMiS checkout has local changes; refusing live import")

    # The TLS package imports the generic PyUSB transport at module load time.
    # This tool never instantiates it; empty modules avoid adding PyUSB merely
    # to use the pure-Python TLS state machine.
    usb = types.ModuleType("usb")
    usb_core = types.ModuleType("usb.core")
    usb_util = types.ModuleType("usb.util")
    usb.core = usb_core  # type: ignore[attr-defined]
    usb.util = usb_util  # type: ignore[attr-defined]
    sys.modules["usb"] = usb
    sys.modules["usb.core"] = usb_core
    sys.modules["usb.util"] = usb_util
    sys.path.insert(0, str(TUDOR_PYDRV))
    logging.disable(logging.CRITICAL)
    import tudor

    return tudor


class KensingtonTudorCommunication:
    """Minimal Tudor communication facade; all I/O remains on physical MI_01."""

    def __init__(
        self,
        transport: LibusbPairingTransport,
        *,
        allowed_application_commands: frozenset[int] = frozenset(),
        allow_interrupt_events: bool = False,
        application_command_validator: Callable[[bytes], None] | None = None,
    ) -> None:
        self.transport = transport
        self.tls_session: Any | None = None
        self.allowed_application_commands = allowed_application_commands
        self.allow_interrupt_events = allow_interrupt_events
        self.application_command_validator = application_command_validator
        self.application_commands: list[int] = []

    def close(self) -> None:
        pass

    def reset(self) -> None:
        raise PairingError("USB reset is forbidden by the TLS smoke tool")

    def send_command(
        self,
        command: bytes,
        response_size: int,
        timeout: int = 2000,
        raw: bool = False,
        check_response: bool = True,
    ) -> bytes:
        del timeout
        if not command:
            raise PairingError("empty Tudor command is forbidden")
        if raw:
            if command[0] not in (0x44, 20, 21, 22, 23):
                raise PairingError(
                    f"non-TLS command 0x{command[0]:02x} is forbidden"
                )
            return self.transport.send_command(command, response_size)
        if self.tls_session is None:
            raise PairingError("plaintext Tudor application commands are forbidden")
        if command[0] not in self.allowed_application_commands:
            raise PairingError(
                f"application command 0x{command[0]:02x} is not allowlisted"
            )
        if self.application_command_validator is not None:
            self.application_command_validator(command)
        self.application_commands.append(command[0])
        wire_command = self.tls_session.wrap(command)
        wire_response = self.transport.send_command(wire_command, response_size + 0x45)
        response = self.tls_session.unwrap(wire_response)
        if len(response) < 2:
            raise PairingError("Tudor application command returned a short response")
        status = int.from_bytes(response[:2], "little")
        if check_response and status not in (0, 0x412, 0x5CC):
            raise PairingError(f"Tudor command failed with status 0x{status:04x}")
        return response

    def set_tls_session(self, session: Any | None) -> None:
        self.tls_session = session

    def remote_tls_status(self) -> bool:
        return self.transport.remote_tls_status()

    def write_dft(self, _data: bytes) -> None:
        raise PairingError("DFT writes are forbidden by the TLS smoke tool")

    def get_event_data(self) -> bytes:
        if not self.allow_interrupt_events:
            raise PairingError("event reads are outside this tool's allowlist")
        return self.transport.interrupt_in()


def tudor_pairing(tudor: Any, bundle: PairingBundle) -> Any:
    host = tudor.sensor.SensorCertificate(
        bundle.host_certificate.cert_type,
        bundle.host_certificate.public_key,
        bundle.host_certificate.signature,
    )
    sensor = tudor.sensor.SensorCertificate(
        bundle.sensor_certificate.cert_type,
        bundle.sensor_certificate.public_key,
        bundle.sensor_certificate.signature,
    )
    return tudor.sensor.SensorPairingData(bundle.private_key, host, sensor)


def offline_client_hello_shape(tudor: Any, pairing: Any) -> dict[str, object]:
    remote_key = tudor.tls.TlsEccRemoteKey(
        pairing.priv_key, pairing.host_cert, pairing.sensor_cert
    )
    session = tudor.tls.TlsSession(object(), remote_key)
    session.record_layer = tudor.tls.TlsRecordLayer(session)
    session.handshake_proto = tudor.tls.TlsHandshakeProtocol(
        session, session.record_layer
    )
    session.handshake_proto.cipher_suites += remote_key.cipher_suites
    session.handshake_proto.start_handshake()
    record = session.record_layer.flush_send_buffer()
    logical_length = 4 + len(record)
    return {
        "tls_record_length": len(record),
        "tls_content_type": record[0],
        "tls_version": record[1:3].hex(),
        "logical_length_with_tls_data_prefix": logical_length,
        "wire_length": (logical_length + 7) // 8 * 8,
        "wValue": logical_length % 8,
        "offered_cipher_suite_count": len(remote_key.cipher_suites),
    }


def dry_run_report() -> dict[str, object]:
    return {
        "dry_run": True,
        "usb_opened": False,
        "pairing_read": False,
        "pinned_tudor_revision": PINNED_TUDOR_COMMIT,
        "bounded_sequence": [
            "validate root-owned mode-0600 pairing bundle and certificate chain",
            "claim only physical MI_01 while requiring MI_00/usbhid",
            "require remote TLS state to be inactive",
            "establish one TLS 1.2 session using the saved Linux pairing",
            "confirm remote TLS state active",
            "send one authenticated close_notify and require remote state inactive",
            "release MI_01 and re-check MI_00",
        ],
        "forbidden_operations": [
            "PAIR",
            "GET_VERSION stale-session clearance",
            "USB reset",
            "set_configuration",
            "kernel-driver detach",
            "MI_00 transfer",
            "ownership reset",
            "storage format",
            "enrollment or template deletion",
            "firmware update",
        ],
        "live_requirements": {
            "root": True,
            "active_private_usbmon_capture": str(DEFAULT_CAPTURE),
            "approval_token": APPROVAL_TOKEN,
        },
    }


def execute_live(capture_file: Path) -> tuple[dict[str, object], bool]:
    report: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "capture_file": str(capture_file),
        "capture_active_before_usb": capture_is_active(capture_file),
        "pair_attempts": 0,
        "pairing_material_logged": False,
        "session_established": False,
        "close_attempts": 0,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
    }
    if not report["capture_active_before_usb"]:
        report["error"] = "the requested tcpdump capture is not active"
        return report, False

    transport: LibusbPairingTransport | None = None
    try:
        bundle = load_pairing_bundle()
        tudor = load_pinned_tudor()
        pairing = tudor_pairing(tudor, bundle)
        report["client_hello"] = offline_client_hello_shape(tudor, pairing)
        if not capture_is_active(capture_file):
            raise PairingError("tcpdump stopped before USB access")

        with LibusbPairingTransport() as transport:
            if transport.remote_tls_status():
                raise PairingError(
                    "remote TLS session is already active; no automatic clearance is allowed"
                )
            communication = KensingtonTudorCommunication(transport)
            remote_key = tudor.tls.TlsEccRemoteKey(
                pairing.priv_key, pairing.host_cert, pairing.sensor_cert
            )
            session = tudor.tls.TlsSession(communication, remote_key)
            try:
                session.establish()
                report["session_established"] = bool(session.established)
                if not report["session_established"]:
                    raise PairingError("host TLS state was not established")
                communication.set_tls_session(session)
                report["close_attempts"] = 1
                session.close()
                communication.set_tls_session(None)
                final_status = transport.remote_tls_status()
                report["final_remote_tls_established"] = final_status
                if final_status:
                    raise PairingError("sensor remained in TLS after close_notify")
            except Exception:
                try:
                    report["remote_tls_established_after_error"] = (
                        transport.remote_tls_status()
                    )
                except Exception:
                    report["remote_tls_status_after_error"] = "unavailable"
                raise

        report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        if transport.hid_kernel_active_after != 1:
            raise PairingError("MI_00 was not kernel-owned after the TLS smoke test")
        report["transfer_count"] = transport.transfer_count
        report["pair_attempts"] = transport.pair_attempts
        report["capture_active_after_session"] = capture_is_active(capture_file)
        report["success"] = True
        return report, True
    except Exception as error:
        if transport is not None:
            report["transfer_count"] = transport.transfer_count
            report["pair_attempts"] = transport.pair_attempts
            report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        report["error"] = str(error) or type(error).__name__
        report["success"] = False
        return report, False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute-session-smoke", action="store_true")
    parser.add_argument("--approval-token")
    parser.add_argument("--capture-file", type=Path, default=DEFAULT_CAPTURE)
    args = parser.parse_args()

    if not args.execute_session_smoke:
        print(json.dumps(dry_run_report(), indent=2, sort_keys=True))
        return 0
    if args.approval_token != APPROVAL_TOKEN:
        parser.error(f"--approval-token must be {APPROVAL_TOKEN}")
    if os.geteuid() != 0:
        parser.error("live TLS smoke must run as root to read pairing.bin")

    report, success = execute_live(args.capture_file)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
