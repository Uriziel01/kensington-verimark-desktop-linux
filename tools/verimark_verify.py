#!/usr/bin/env python3
"""Run one non-enrolling VeriMark fingerprint verification attempt.

The command establishes Tudor TLS with the saved Linux pairing, enables only
the transient event/frame operations needed for one capture, performs
identify-without-identifiers, cleans up the frame/event state, and closes TLS.
It never prints or stores an image, template identifier, user identifier,
match score, or protocol payload.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from verimark_first_query import capture_is_active
from verimark_pair import LibusbPairingTransport, PairingError, UsbTimeout
from verimark_probe import PID, VID
from verimark_tls_smoke import (
    KensingtonTudorCommunication,
    load_pairing_bundle,
    load_pinned_tudor,
    tudor_pairing,
)


APPROVAL_TOKEN = "VERIFY_EXISTING_TEMPLATE_ONCE"
DEFAULT_CAPTURE = Path("/tmp/verimark-linux-verify.pcap")

EVENT_CONFIG = 0x86
EVENT_READ = 0x87
FRAME_ACQUIRE = 0x80
FRAME_FINISH = 0x81
IDENTIFY = 0x99
ALLOWED_APPLICATION_COMMANDS = frozenset(
    {EVENT_CONFIG, EVENT_READ, FRAME_ACQUIRE, FRAME_FINISH, IDENTIFY}
)

EVENT_FINGER_DOWN = 1
EVENT_FINGER_UP = 2
EVENT_FRAME_READY = 24
STATUS_SUCCESS = (0, 0x412, 0x5CC)
STATUS_PROCESSING = 0x6EA
STATUS_MATCH_FAILED = 0x509
STATUS_OBJECT_MISSING = 0x683
class VerificationError(PairingError):
    pass


class VerificationFlow:
    def __init__(self, communication: KensingtonTudorCommunication) -> None:
        self.communication = communication
        self.event_sequence = 0
        self.num_pending_events = 0
        self.legacy_events = False
        self.events_enabled = False
        self.frame_active = False
        self.cleanup_errors: list[str] = []

    def set_event_mask(self, event_types: set[int]) -> None:
        mask = 0
        for event_type in event_types:
            mask |= 1 << event_type
        request = struct.pack(
            "<B8II",
            EVENT_CONFIG,
            mask,
            mask,
            mask,
            mask,
            mask,
            mask,
            mask,
            mask,
            0 if mask else 4,
        )
        response = self.communication.send_command(request, 66)
        if len(response) != 66:
            raise VerificationError("EVENT_CONFIG returned an unexpected length")
        self.event_sequence = int.from_bytes(response[64:66], "little")
        self.num_pending_events = 0
        self.events_enabled = bool(event_types)

    def acquire_frame(self, capture_parameter: int = 4116) -> None:
        if capture_parameter not in (12, 4116):
            raise VerificationError("unsupported frame-acquire parameter")
        request = struct.pack(
            "<BIIHxBBBBB",
            FRAME_ACQUIRE,
            capture_parameter,
            1,
            1,
            8,
            1,
            1,
            1,
            0,
        )
        for attempt in range(3):
            response = self.communication.send_command(
                request, 2, check_response=False
            )
            if len(response) != 2:
                raise VerificationError("FRAME_ACQUIRE returned an unexpected length")
            status = int.from_bytes(response, "little")
            if status in STATUS_SUCCESS:
                self.frame_active = True
                return
            if status != STATUS_PROCESSING or attempt == 2:
                raise VerificationError(
                    f"FRAME_ACQUIRE failed with status 0x{status:04x}"
                )
        raise VerificationError("FRAME_ACQUIRE exhausted its bounded attempts")

    def finish_frame(self) -> None:
        response = self.communication.send_command(bytes([FRAME_FINISH]), 2)
        if len(response) != 2:
            raise VerificationError("FRAME_FINISH returned an unexpected length")
        self.frame_active = False

    def _read_events(self) -> list[int]:
        request = (
            struct.pack("<BHH", EVENT_READ, self.event_sequence, 32)
            if self.legacy_events
            else struct.pack("<BHHI", EVENT_READ, self.event_sequence, 32, 1)
        )
        response = self.communication.send_command(
            request, 390, check_response=False
        )
        if len(response) < 2:
            raise VerificationError("EVENT_READ returned a short response")
        status = int.from_bytes(response[:2], "little")
        if status in (0x405, 0x406, 0x407) and not self.legacy_events:
            self.legacy_events = True
            return self._read_events()
        if status not in STATUS_SUCCESS:
            raise VerificationError(f"EVENT_READ failed with status 0x{status:04x}")
        if len(response) < 6:
            raise VerificationError("EVENT_READ response has no event header")
        event_count = int.from_bytes(response[2:4], "little")
        num_pending = int.from_bytes(response[4:6], "little")
        required = 6 + event_count * 12
        if len(response) < required:
            raise VerificationError("EVENT_READ response truncates its event list")
        event_types = [response[6 + index * 12] for index in range(event_count)]
        if self.legacy_events:
            if num_pending < event_count:
                raise VerificationError("legacy EVENT_READ returned an invalid pending count")
            self.num_pending_events = num_pending - event_count
        else:
            self.num_pending_events = num_pending
        self.event_sequence = (self.event_sequence + event_count) & 0xFFFF
        return event_types

    def wait_for_events(
        self, required_events: set[int], timeout_seconds: float = 60.0
    ) -> None:
        required = set(required_events)
        deadline = time.monotonic() + timeout_seconds
        while required:
            if time.monotonic() >= deadline:
                raise VerificationError("timed out waiting for sensor events")
            if self.num_pending_events == 0:
                try:
                    event_data = self.communication.get_event_data()
                except UsbTimeout:
                    continue
                if len(event_data) < 7:
                    raise VerificationError(
                        "MI_01 event packet is shorter than seven bytes"
                    )
                sensor_sequence = event_data[6] & 0x1F
                if sensor_sequence == (self.event_sequence & 0x1F):
                    continue
            for event_type in self._read_events():
                required.discard(event_type)

    def wait_for_frame(self, timeout_seconds: float = 60.0) -> None:
        self.wait_for_events(
            {EVENT_FINGER_DOWN, EVENT_FRAME_READY}, timeout_seconds
        )

    def identify(self) -> str:
        request = struct.pack("<BI4xI", IDENTIFY, 1, 0)
        response = self.communication.send_command(
            request, 1602, check_response=False
        )
        if len(response) < 2:
            raise VerificationError("IDENTIFY returned a short response")
        status = int.from_bytes(response[:2], "little")
        if status in (STATUS_MATCH_FAILED, STATUS_OBJECT_MISSING):
            return "nonmatch"
        if status not in STATUS_SUCCESS:
            raise VerificationError(f"IDENTIFY failed with status 0x{status:04x}")
        if len(response) < 66:
            raise VerificationError("successful IDENTIFY response is too short")
        match_stats_length, y_length, z_length = struct.unpack(
            "<3I", response[18:30]
        )
        if match_stats_length != 36:
            raise VerificationError("IDENTIFY returned unexpected match statistics")
        required = 30 + match_stats_length + y_length + z_length
        if len(response) < required:
            raise VerificationError("IDENTIFY response truncates its result data")
        match_score = int.from_bytes(response[30:34], "little")
        return "match" if match_score > 0 else "nonmatch"

    def cleanup(self) -> None:
        if self.events_enabled:
            try:
                self.set_event_mask(set())
            except Exception as error:
                self.cleanup_errors.append(f"event cleanup: {error}")
        if self.frame_active:
            try:
                self.finish_frame()
            except Exception as error:
                self.cleanup_errors.append(f"frame cleanup: {error}")

    def capture_and_identify(
        self,
        *,
        prompt: Callable[[], None],
        timeout_seconds: float = 60.0,
    ) -> dict[str, object]:
        try:
            self.set_event_mask({EVENT_FRAME_READY})
            self.acquire_frame()
            self.set_event_mask({EVENT_FINGER_DOWN, EVENT_FRAME_READY})
            prompt()
            self.wait_for_frame(timeout_seconds)
            self.set_event_mask(set())
            self.finish_frame()
            return {"actual_result": self.identify()}
        finally:
            self.cleanup()


def command_counts(commands: list[int]) -> dict[str, int]:
    return {
        f"0x{opcode:02x}": count
        for opcode, count in sorted(Counter(commands).items())
    }


def dry_run_report() -> dict[str, object]:
    return {
        "dry_run": True,
        "usb_opened": False,
        "pairing_read": False,
        "allowed_application_commands": [
            "0x80 FRAME_ACQUIRE",
            "0x81 FRAME_FINISH",
            "0x86 EVENT_CONFIG",
            "0x87 EVENT_READ",
            "0x99 IDENTIFY",
        ],
        "forbidden": [
            "pairing and ownership",
            "enrollment opcode 0x96",
            "database write/delete/format",
            "storage write/format",
            "USB reset or configuration",
            "kernel-driver detach or MI_00 access",
            "firmware and bootloader operations",
            "image, template ID, user ID, match score, or payload output",
        ],
        "live_requirements": {
            "root": True,
            "active_private_usbmon_capture": str(DEFAULT_CAPTURE),
            "approval_token": APPROVAL_TOKEN,
            "expected_result": "match or nonmatch",
        },
    }


def execute_live(
    capture_file: Path, expected_result: str
) -> tuple[dict[str, object], bool]:
    report: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "capture_file": str(capture_file),
        "capture_active_before_usb": capture_is_active(capture_file),
        "expected_result": expected_result,
        "pair_attempts": 0,
        "enrollment_attempts": 0,
        "biometric_payload_logged": False,
        "template_identifiers_logged": False,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
        "close_attempts": 0,
    }
    if not report["capture_active_before_usb"]:
        report["error"] = "the requested tcpdump capture is not active"
        return report, False

    transport: LibusbPairingTransport | None = None
    try:
        bundle = load_pairing_bundle()
        tudor = load_pinned_tudor()
        pairing = tudor_pairing(tudor, bundle)
        if not capture_is_active(capture_file):
            raise VerificationError("tcpdump stopped before USB access")

        operation_error: BaseException | None = None
        result: dict[str, object] | None = None
        with LibusbPairingTransport() as transport:
            if transport.remote_tls_status():
                raise VerificationError(
                    "remote TLS is already active; no automatic clearance is allowed"
                )
            communication = KensingtonTudorCommunication(
                transport,
                allowed_application_commands=ALLOWED_APPLICATION_COMMANDS,
                allow_interrupt_events=True,
            )
            remote_key = tudor.tls.TlsEccRemoteKey(
                pairing.priv_key, pairing.host_cert, pairing.sensor_cert
            )
            session = tudor.tls.TlsSession(communication, remote_key)
            try:
                session.establish()
                report["session_established"] = bool(session.established)
                if not session.established:
                    raise VerificationError("host TLS state was not established")
                communication.set_tls_session(session)
                flow = VerificationFlow(communication)
                result = flow.capture_and_identify(
                    prompt=lambda: print(
                        "Now touch the fingerprint reader once.",
                        file=sys.stderr,
                        flush=True,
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
                            report["tls_close_error"] = str(error) or type(error).__name__
                try:
                    report["final_remote_tls_established"] = (
                        transport.remote_tls_status()
                    )
                except Exception:
                    report["final_remote_tls_status"] = "unavailable"

            report["application_command_counts"] = command_counts(
                communication.application_commands
            )
            if operation_error is not None:
                if isinstance(operation_error, KeyboardInterrupt):
                    raise VerificationError("verification cancelled by user")
                raise operation_error
            assert result is not None
            report.update(result)

        report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        report["transfer_count"] = transport.transfer_count
        report["pair_attempts"] = transport.pair_attempts
        report["capture_active_after_verification"] = capture_is_active(capture_file)
        if transport.hid_kernel_active_after != 1:
            raise VerificationError("MI_00 was not kernel-owned after verification")
        if report.get("final_remote_tls_established") is not False:
            raise VerificationError("sensor TLS state was not cleanly closed")
        actual_result = report["actual_result"]
        success = actual_result == expected_result
        report["success"] = success
        if not success:
            report["error"] = (
                f"expected {expected_result}, sensor reported {actual_result}"
            )
        return report, success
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
    parser.add_argument("--execute-verification", action="store_true")
    parser.add_argument("--expect", choices=("match", "nonmatch"))
    parser.add_argument("--approval-token")
    parser.add_argument("--capture-file", type=Path, default=DEFAULT_CAPTURE)
    args = parser.parse_args()

    if not args.execute_verification:
        print(json.dumps(dry_run_report(), indent=2, sort_keys=True))
        return 0
    if args.expect is None:
        parser.error("--expect match or --expect nonmatch is required")
    if args.approval_token != APPROVAL_TOKEN:
        parser.error(f"--approval-token must be {APPROVAL_TOKEN}")
    if os.geteuid() != 0:
        parser.error("live verification must run as root to read pairing.bin")

    report, success = execute_live(args.capture_file, args.expect)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
