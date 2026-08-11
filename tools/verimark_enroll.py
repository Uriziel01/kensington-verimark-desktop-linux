#!/usr/bin/env python3
"""Create one explicitly approved Linux-owned VeriMark test enrollment.

Dry-run is the default. The live path starts one bounded enrollment session,
captures repeated samples of the same finger, commits exactly one sensor-
generated template under a private Linux label, records its identifiers in a
root-only local file, finishes the enrollment session, and closes TLS.

No biometric payload, template identifier, user identifier, quality value, or
protocol plaintext is printed. The tool cannot enumerate, delete, overwrite,
format, reset, re-pair, change ownership, update firmware, or access MI_00.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import stat
import struct
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Callable

from verimark_first_query import capture_is_active
from verimark_pair import DEFAULT_OUTPUT_DIR, LibusbPairingTransport, PairingError
from verimark_probe import PID, VID
from verimark_tls_smoke import (
    KensingtonTudorCommunication,
    load_pairing_bundle,
    load_pinned_tudor,
    tudor_pairing,
)
from verimark_verify import (
    EVENT_CONFIG,
    EVENT_FINGER_DOWN,
    EVENT_FINGER_UP,
    EVENT_FRAME_READY,
    EVENT_READ,
    FRAME_ACQUIRE,
    FRAME_FINISH,
    VerificationFlow,
    command_counts,
)


APPROVAL_TOKEN = "CREATE_ONE_LINUX_TEST_ENROLLMENT"
DEFAULT_CAPTURE = Path("/tmp/verimark-linux-enrollment.pcap")

ENROLL = 0x96
ENROLL_START = 1
ENROLL_ADD_IMAGE = 2
ENROLL_COMMIT = 3
ENROLL_FINISH = 4

ALLOWED_APPLICATION_COMMANDS = frozenset(
    {FRAME_ACQUIRE, FRAME_FINISH, EVENT_CONFIG, EVENT_READ, ENROLL}
)
ALLOWED_EVENT_MASKS = frozenset(
    {
        0,
        1 << EVENT_FINGER_UP,
        1 << EVENT_FRAME_READY,
        (1 << EVENT_FINGER_DOWN) | (1 << EVENT_FRAME_READY),
    }
)

EXPECTED_ACCEPTED_SAMPLES = 10
MAX_CAPTURE_ATTEMPTS = 20
TEMPLATE_ID_SIZE = 16
USER_ID_SIZE = 76
FINGER_ID_UNKNOWN = 0


class EnrollmentError(PairingError):
    pass


def generate_linux_user_id(
    *, enrollment_date: date | None = None, random_id: str | None = None
) -> bytes:
    current_date = enrollment_date or date.today()
    suffix = (random_id or secrets.token_hex(4)).upper()
    valid_suffix = len(suffix) == 8 and all(
        character in "0123456789ABCDEF" for character in suffix
    )
    if not valid_suffix:
        raise EnrollmentError(
            "internal enrollment label is not eight hexadecimal characters"
        )
    label = f"FP1-{current_date:%Y%m%d}-0-{suffix}-linux".encode("ascii")
    if len(label) >= USER_ID_SIZE:
        raise EnrollmentError("internal enrollment label is too long")
    return label.ljust(USER_ID_SIZE, b"\0")


def build_commit_container(
    template_id: bytes, user_id: bytes, finger_id: int = FINGER_ID_UNKNOWN
) -> bytes:
    if len(template_id) != TEMPLATE_ID_SIZE or template_id == bytes(TEMPLATE_ID_SIZE):
        raise EnrollmentError("sensor returned an invalid final template identifier")
    if len(user_id) != USER_ID_SIZE:
        raise EnrollmentError("Linux enrollment user identifier has an invalid length")
    if not 0 <= finger_id <= 10:
        raise EnrollmentError("finger identifier is outside the libfprint range")
    values = ((0, template_id), (1, user_id), (2, bytes([finger_id])))
    return b"".join(
        struct.pack("<HI", tag, len(value)) + value for tag, value in values
    )


def _parse_commit_container(container: bytes) -> dict[int, bytes]:
    values: dict[int, bytes] = {}
    offset = 0
    while offset < len(container):
        if len(container) - offset < 6:
            raise EnrollmentError("enrollment commit truncates a tag header")
        tag, length = struct.unpack_from("<HI", container, offset)
        offset += 6
        if tag in values or length > len(container) - offset:
            raise EnrollmentError("enrollment commit contains an invalid tag")
        values[tag] = container[offset : offset + length]
        offset += length
    return values


def validate_enrollment_command(command: bytes) -> None:
    if not command:
        raise EnrollmentError("empty enrollment command")
    opcode = command[0]
    if opcode == FRAME_ACQUIRE:
        expected = struct.pack(
            "<BIIHxBBBBB", FRAME_ACQUIRE, 12, 1, 1, 8, 1, 1, 1, 0
        )
        if command != expected:
            raise EnrollmentError("FRAME_ACQUIRE is outside the enrollment shape")
        return
    if opcode == FRAME_FINISH:
        if command != bytes([FRAME_FINISH]):
            raise EnrollmentError("FRAME_FINISH is outside the enrollment shape")
        return
    if opcode == EVENT_CONFIG:
        if len(command) != 37:
            raise EnrollmentError("EVENT_CONFIG has an invalid length")
        unpacked = struct.unpack("<B8II", command)
        masks = unpacked[1:9]
        final_parameter = unpacked[9]
        if len(set(masks)) != 1 or masks[0] not in ALLOWED_EVENT_MASKS:
            raise EnrollmentError("EVENT_CONFIG mask is outside enrollment")
        if final_parameter != (0 if masks[0] else 4):
            raise EnrollmentError("EVENT_CONFIG final parameter is invalid")
        return
    if opcode == EVENT_READ:
        if len(command) == 5:
            _opcode, _sequence, maximum = struct.unpack("<BHH", command)
        elif len(command) == 9:
            _opcode, _sequence, maximum, modern = struct.unpack("<BHHI", command)
            if modern != 1:
                raise EnrollmentError("EVENT_READ modern selector is invalid")
        else:
            raise EnrollmentError("EVENT_READ has an invalid length")
        if maximum != 32:
            raise EnrollmentError("EVENT_READ maximum is outside enrollment")
        return
    if opcode != ENROLL or len(command) < 5:
        raise EnrollmentError(f"command 0x{opcode:02x} is outside enrollment")

    subcommand = int.from_bytes(command[1:5], "little")
    if subcommand == ENROLL_START:
        if command != struct.pack("<BIII", ENROLL, ENROLL_START, 0, 0):
            raise EnrollmentError("ENROLL_START has an invalid shape")
        return
    if subcommand == ENROLL_ADD_IMAGE:
        if command != struct.pack("<BI", ENROLL, ENROLL_ADD_IMAGE):
            raise EnrollmentError("ENROLL_ADD_IMAGE has an invalid shape")
        return
    if subcommand == ENROLL_FINISH:
        if command != struct.pack("<BI", ENROLL, ENROLL_FINISH):
            raise EnrollmentError("ENROLL_FINISH has an invalid shape")
        return
    if subcommand != ENROLL_COMMIT or len(command) < 13:
        raise EnrollmentError("unknown enrollment subcommand")

    reserved, container_length = struct.unpack_from("<II", command, 5)
    container = command[13:]
    if reserved != 0 or container_length != len(container):
        raise EnrollmentError("ENROLL_COMMIT header is invalid")
    values = _parse_commit_container(container)
    if set(values) != {0, 1, 2}:
        raise EnrollmentError("ENROLL_COMMIT must contain exactly three tags")
    if (
        len(values[0]) != TEMPLATE_ID_SIZE
        or values[0] == bytes(TEMPLATE_ID_SIZE)
        or len(values[1]) != USER_ID_SIZE
        or len(values[2]) != 1
        or values[2][0] > 10
    ):
        raise EnrollmentError("ENROLL_COMMIT tag lengths are invalid")


class SecureEnrollmentStore:
    """Private recovery record for exactly the project-created template."""

    def __init__(self, directory: Path, *, require_root: bool = True) -> None:
        self.directory = directory
        self.require_root = require_root
        self.pending_path = directory / "enrollment.pending"
        self.enrollment_path = directory / "enrollment.json"

    def validate_empty(self) -> None:
        if self.require_root and os.geteuid() != 0:
            raise EnrollmentError("live enrollment storage requires root")
        if not self.directory.is_absolute():
            raise EnrollmentError("enrollment storage path must be absolute")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise EnrollmentError("enrollment storage is not a real directory")
        if info.st_uid != os.geteuid():
            raise EnrollmentError("enrollment storage has an unexpected owner")
        os.chmod(self.directory, 0o700)
        for path in (self.pending_path, self.enrollment_path):
            if path.is_symlink():
                raise EnrollmentError(f"refusing symlink: {path.name}")
        if self.enrollment_path.exists():
            raise EnrollmentError(
                "enrollment.json already exists; refusing a second enrollment"
            )
        if self.pending_path.exists():
            raise EnrollmentError("enrollment.pending requires recovery review")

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
            raise EnrollmentError("private enrollment record has unsafe permissions")

    def _fsync_directory(self) -> None:
        descriptor = os.open(
            self.directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        )
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def save_pending(self, template_id: bytes, user_id: bytes, finger_id: int) -> None:
        record = {
            "schema": 1,
            "state": "commit-may-have-run",
            "template_id": template_id.hex(),
            "user_id": user_id.hex(),
            "finger_id": finger_id,
        }
        data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
        self._exclusive_write(self.pending_path, data)
        self._fsync_directory()

    def finalize(self) -> None:
        record = json.loads(self.pending_path.read_text())
        record["state"] = "committed"
        data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
        self._exclusive_write(self.enrollment_path, data)
        self._fsync_directory()
        self.pending_path.unlink()
        self._fsync_directory()


class EnrollmentFlow(VerificationFlow):
    def __init__(
        self,
        communication: KensingtonTudorCommunication,
        store: SecureEnrollmentStore,
        user_id: bytes,
        *,
        finger_id: int = FINGER_ID_UNKNOWN,
        before_persistent_write: Callable[[], None] = lambda: None,
    ) -> None:
        super().__init__(communication)
        self.store = store
        self.user_id = user_id
        self.finger_id = finger_id
        self.before_persistent_write = before_persistent_write
        self.enrollment_started = False
        self.enrollment_finished = False
        self.commit_attempts = 0
        self.commit_succeeded = False
        self.finish_attempts = 0
        self.template_persisted = False
        self.subcommands: list[int] = []

    def _send_enrollment(self, command: bytes, response_size: int) -> bytes:
        self.subcommands.append(int.from_bytes(command[1:5], "little"))
        return self.communication.send_command(command, response_size)

    def start_enrollment(self) -> None:
        self.enrollment_started = True
        response = self._send_enrollment(
            struct.pack("<BIII", ENROLL, ENROLL_START, 0, 0), 6
        )
        if len(response) != 6 or int.from_bytes(response[2:6], "little") != 0:
            raise EnrollmentError("ENROLL_START returned an unexpected response")

    def finish_enrollment(self) -> None:
        if self.finish_attempts != 0:
            raise EnrollmentError("ENROLL_FINISH may be attempted only once")
        self.finish_attempts += 1
        response = self._send_enrollment(
            struct.pack("<BI", ENROLL, ENROLL_FINISH), 2
        )
        if len(response) != 2:
            raise EnrollmentError("ENROLL_FINISH returned an unexpected response")
        self.enrollment_finished = True

    def capture_sample(
        self, attempt: int, prompt: Callable[[str], None], timeout_seconds: float
    ) -> None:
        self.set_event_mask({EVENT_FINGER_UP})
        prompt(f"Enrollment sample {attempt}: lift your finger completely.")
        self.wait_for_events({EVENT_FINGER_UP}, timeout_seconds)
        self.set_event_mask({EVENT_FRAME_READY})
        self.acquire_frame(12)
        self.set_event_mask({EVENT_FINGER_DOWN, EVENT_FRAME_READY})
        prompt(f"Enrollment sample {attempt}: touch the same finger now.")
        self.wait_for_events(
            {EVENT_FINGER_DOWN, EVENT_FRAME_READY}, timeout_seconds
        )
        self.set_event_mask(set())
        self.finish_frame()

    def add_image(self) -> dict[str, object]:
        response = self._send_enrollment(
            struct.pack("<BI", ENROLL, ENROLL_ADD_IMAGE), 82
        )
        if len(response) != 82:
            raise EnrollmentError("ENROLL_ADD_IMAGE returned an unexpected length")
        if int.from_bytes(response[18:22], "little") != 60:
            raise EnrollmentError("ENROLL_ADD_IMAGE returned an invalid stats size")
        stats = response[22:82]
        progress = int.from_bytes(stats[2:4], "little")
        quality = int.from_bytes(stats[20:24], "little")
        redundant = int.from_bytes(stats[24:28], "little")
        rejected = int.from_bytes(stats[28:32], "little")
        template_count = int.from_bytes(stats[36:40], "little")
        enroll_status = int.from_bytes(stats[48:52], "little")
        has_fixed_pattern = int.from_bytes(stats[56:60], "little")
        if progress > 100:
            raise EnrollmentError("sensor enrollment progress exceeds 100")
        if enroll_status != 0:
            raise EnrollmentError(
                f"sensor enrollment failed with status 0x{enroll_status:08x}"
            )
        rejection_reason: str | None = None
        if rejected:
            if redundant:
                rejection_reason = "redundant"
            elif has_fixed_pattern:
                rejection_reason = "fixed-pattern"
            elif quality == 0:
                rejection_reason = "quality-unavailable"
            else:
                rejection_reason = "low-quality"
        template_id = response[2:18]
        if progress == 100:
            if rejected:
                raise EnrollmentError("sensor marked the completed sample as rejected")
            if template_id == bytes(TEMPLATE_ID_SIZE) or template_count == 0:
                raise EnrollmentError("completed enrollment has no template identifier")
        return {
            "progress": progress,
            "template_count": template_count,
            "rejected": bool(rejected),
            "rejection_reason": rejection_reason,
            "template_id": template_id,
        }

    def commit_enrollment(self, template_id: bytes) -> None:
        container = build_commit_container(template_id, self.user_id, self.finger_id)
        command = struct.pack(
            "<BIII", ENROLL, ENROLL_COMMIT, 0, len(container)
        ) + container
        self.before_persistent_write()
        self.store.save_pending(template_id, self.user_id, self.finger_id)
        self.commit_attempts += 1
        response = self._send_enrollment(command, 2)
        if len(response) != 2:
            raise EnrollmentError("ENROLL_COMMIT returned an unexpected response")
        self.commit_succeeded = True

    def cleanup(self) -> None:
        super().cleanup()
        if self.enrollment_started and self.finish_attempts == 0:
            try:
                self.finish_enrollment()
            except Exception as error:
                self.cleanup_errors.append(f"enrollment cleanup: {error}")

    def run(
        self,
        *,
        prompt: Callable[[str], None],
        timeout_seconds: float = 60.0,
        max_attempts: int = MAX_CAPTURE_ATTEMPTS,
    ) -> dict[str, object]:
        rejected_samples = 0
        last_progress = 0
        try:
            self.start_enrollment()
            for attempt in range(1, max_attempts + 1):
                self.capture_sample(attempt, prompt, timeout_seconds)
                sample = self.add_image()
                progress = int(sample["progress"])
                if progress < last_progress:
                    raise EnrollmentError("sensor enrollment progress moved backwards")
                last_progress = progress
                if sample["rejected"]:
                    rejected_samples += 1
                    prompt(
                        f"Sample rejected ({sample['rejection_reason']}); "
                        "repeat the same finger."
                    )
                else:
                    prompt(f"Sample accepted; sensor progress is {progress} percent.")
                if progress != 100:
                    continue
                template_id = sample["template_id"]
                if not isinstance(template_id, bytes):
                    raise EnrollmentError("internal template identifier type error")
                self.commit_enrollment(template_id)
                self.finish_enrollment()
                self.store.finalize()
                self.template_persisted = True
                return {
                    "capture_attempts": attempt,
                    "accepted_samples": int(sample["template_count"]),
                    "rejected_samples": rejected_samples,
                    "final_progress": 100,
                    "template_persisted": True,
                }
            raise EnrollmentError(
                f"enrollment did not complete within {max_attempts} capture attempts"
            )
        finally:
            self.cleanup()


def enrollment_subcommand_counts(subcommands: list[int]) -> dict[str, int]:
    names = {
        ENROLL_START: "start",
        ENROLL_ADD_IMAGE: "add-image",
        ENROLL_COMMIT: "commit",
        ENROLL_FINISH: "finish",
    }
    return {
        f"{subcommand} {names.get(subcommand, 'unknown')}": count
        for subcommand, count in sorted(Counter(subcommands).items())
    }


def dry_run_report() -> dict[str, object]:
    return {
        "dry_run": True,
        "usb_opened": False,
        "pairing_read": False,
        "persistent_write_attempted": False,
        "approval_token": APPROVAL_TOKEN,
        "expected_accepted_samples": EXPECTED_ACCEPTED_SAMPLES,
        "maximum_capture_attempts": MAX_CAPTURE_ATTEMPTS,
        "allowed_application_commands": [
            "0x80 FRAME_ACQUIRE enrollment shape only",
            "0x81 FRAME_FINISH",
            "0x86 EVENT_CONFIG bounded masks",
            "0x87 EVENT_READ",
            "0x96 ENROLL subcommands 1-4 with validated commit tags",
        ],
        "forbidden": [
            "template enumeration, overwrite, deletion, cleanup, or format",
            "pairing or ownership",
            "database/storage operations outside one enrollment commit",
            "USB reset, configuration, kernel-driver detach, or MI_00 access",
            "firmware and bootloader operations",
            "biometric payload, template/user identifier, or quality output",
        ],
    }


def execute_live(capture_file: Path) -> tuple[dict[str, object], bool]:
    report: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "capture_file": str(capture_file),
        "capture_active_before_usb": capture_is_active(capture_file),
        "template_write_approved": True,
        "template_identifiers_logged": False,
        "biometric_payload_logged": False,
        "pair_attempts": 0,
        "enrollment_commit_attempts": 0,
        "templates_enumerated": False,
        "templates_deleted": False,
        "storage_formatted": False,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
        "close_attempts": 0,
    }
    if not report["capture_active_before_usb"]:
        report["error"] = "the requested tcpdump capture is not active"
        return report, False

    transport: LibusbPairingTransport | None = None
    flow: EnrollmentFlow | None = None
    store = SecureEnrollmentStore(DEFAULT_OUTPUT_DIR)
    try:
        store.validate_empty()
        bundle = load_pairing_bundle()
        tudor = load_pinned_tudor()
        pairing = tudor_pairing(tudor, bundle)
        user_id = generate_linux_user_id()
        if not capture_is_active(capture_file):
            raise EnrollmentError("tcpdump stopped before USB access")

        operation_error: BaseException | None = None
        result: dict[str, object] | None = None

        def require_active_capture_before_commit() -> None:
            if not capture_is_active(capture_file):
                raise EnrollmentError("tcpdump stopped before enrollment commit")

        with LibusbPairingTransport() as transport:
            if transport.remote_tls_status():
                raise EnrollmentError(
                    "remote TLS is already active; no automatic clearance is allowed"
                )
            communication = KensingtonTudorCommunication(
                transport,
                allowed_application_commands=ALLOWED_APPLICATION_COMMANDS,
                allow_interrupt_events=True,
                application_command_validator=validate_enrollment_command,
            )
            remote_key = tudor.tls.TlsEccRemoteKey(
                pairing.priv_key, pairing.host_cert, pairing.sensor_cert
            )
            session = tudor.tls.TlsSession(communication, remote_key)
            try:
                session.establish()
                report["session_established"] = bool(session.established)
                if not session.established:
                    raise EnrollmentError("host TLS state was not established")
                communication.set_tls_session(session)
                flow = EnrollmentFlow(
                    communication,
                    store,
                    user_id,
                    before_persistent_write=require_active_capture_before_commit,
                )
                result = flow.run(
                    prompt=lambda message: print(
                        message, file=sys.stderr, flush=True
                    )
                )
                report["cleanup_errors"] = flow.cleanup_errors
            except BaseException as error:
                operation_error = error
            finally:
                if session.established:
                    report["close_attempts"] = 1
                    try:
                        session.close()
                        communication.set_tls_session(None)
                    except BaseException as error:
                        if operation_error is None:
                            operation_error = error
                        else:
                            report["tls_close_error"] = (
                                str(error) or type(error).__name__
                            )
                try:
                    report["final_remote_tls_established"] = (
                        transport.remote_tls_status()
                    )
                except Exception:
                    report["final_remote_tls_status"] = "unavailable"

            report["application_command_counts"] = command_counts(
                communication.application_commands
            )
            if flow is not None:
                report["enrollment_subcommand_counts"] = enrollment_subcommand_counts(
                    flow.subcommands
                )
                report["enrollment_commit_attempts"] = flow.commit_attempts
                report["enrollment_commit_succeeded"] = flow.commit_succeeded
                report["enrollment_finish_attempts"] = flow.finish_attempts
                report["cleanup_errors"] = flow.cleanup_errors
            if operation_error is not None:
                if isinstance(operation_error, KeyboardInterrupt):
                    raise EnrollmentError("enrollment cancelled by user")
                raise operation_error
            if result is None:
                raise EnrollmentError("enrollment produced no result")
            report.update(result)

        report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        report["transfer_count"] = transport.transfer_count
        report["pair_attempts"] = transport.pair_attempts
        report["capture_active_after_enrollment"] = capture_is_active(capture_file)
        report["enrollment_file"] = str(store.enrollment_path)
        enrollment_mode = stat.S_IMODE(store.enrollment_path.stat().st_mode)
        report["enrollment_file_mode"] = f"{enrollment_mode:04o}"
        if transport.hid_kernel_active_after != 1:
            raise EnrollmentError("MI_00 was not kernel-owned after enrollment")
        if report.get("final_remote_tls_established") is not False:
            raise EnrollmentError("sensor TLS state was not cleanly closed")
        if not report["capture_active_after_enrollment"]:
            raise EnrollmentError("tcpdump was not active after enrollment")
        report["success"] = bool(report.get("template_persisted"))
        return report, bool(report["success"])
    except Exception as error:
        if transport is not None:
            report["transfer_count"] = transport.transfer_count
            report["pair_attempts"] = transport.pair_attempts
            report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        if flow is not None:
            report["enrollment_commit_attempts"] = flow.commit_attempts
            report["enrollment_commit_succeeded"] = flow.commit_succeeded
            report["enrollment_finish_attempts"] = flow.finish_attempts
            report["cleanup_errors"] = flow.cleanup_errors
        report["error"] = str(error) or type(error).__name__
        report["success"] = False
        return report, False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute-enrollment", action="store_true")
    parser.add_argument("--accept-template-write", action="store_true")
    parser.add_argument("--approval-token")
    parser.add_argument("--capture-file", type=Path, default=DEFAULT_CAPTURE)
    args = parser.parse_args()

    if not args.execute_enrollment:
        print(json.dumps(dry_run_report(), indent=2, sort_keys=True))
        return 0
    if not args.accept_template_write:
        parser.error("--accept-template-write is required")
    if args.approval_token != APPROVAL_TOKEN:
        parser.error(f"--approval-token must be {APPROVAL_TOKEN}")
    if os.geteuid() != 0:
        parser.error("live enrollment must run as root")

    report, success = execute_live(args.capture_file)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
