#!/usr/bin/env python3
"""Interactively test bounded VeriMark LED and capture-indication variants.

The matrices use only cosmetic LED_EX2 frames recovered from the official
Windows driver or reconstructed from a captured Windows command, plus the
already-proven transient EVENT_CONFIG/FRAME_ACQUIRE/FRAME_FINISH operations.
They never pair, enroll, identify, access the database, reset USB, detach
MI_00, change ownership, or touch firmware.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import struct
import subprocess
import sys
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from verimark_first_query import capture_is_active
from verimark_pair import LibusbPairingTransport, PairingError
from verimark_probe import PID, VID
from verimark_tls_smoke import (
    KensingtonTudorCommunication,
    load_pairing_bundle,
    load_pinned_tudor,
    tudor_pairing,
)


APPROVAL_TOKEN = "RUN_BOUNDED_LED_MATRIX"
RED_APPROVAL_TOKEN = "RUN_BOUNDED_RED_LED_MATRIX"

LED_EX2 = 0x39
FRAME_ACQUIRE = 0x80
FRAME_FINISH = 0x81
EVENT_CONFIG = 0x86
ALLOWED_APPLICATION_COMMANDS = frozenset(
    {LED_EX2, FRAME_ACQUIRE, FRAME_FINISH, EVENT_CONFIG}
)

EVENT_FINGER_DOWN_MASK = 1 << 1
EVENT_FRAME_READY_MASK = 1 << 24
KNOWN_LED_SELECTORS = (0x00, 0x29, 0xE8, 0xF4, 0xFA)
SUCCESS_STATUSES = (0, 0x412, 0x5CC)

# Captured prefix:
# 39 00 71 02 00 + this complete 20-byte block + the same block beginning
# again.  A 125-byte command is exactly a five-byte header plus six blocks.
CAPTURED_LED_BLOCK = bytes.fromhex(
    "ffff0000 05 7f 00 20 000000 00 7f7f 0000 0000 0000"
)

# Default events 0, 1, 3, and 5 from the 6 x 124-byte LED event table in
# Kensington's Windows 6.0.9.1132 synaWudfBioUsb132.dll.  Prefixing the table
# record with opcode 0x39 produces the complete command sent to the sensor.
WINDOWS_LED_EVENT_OFF = bytes([LED_EX2]) + bytes.fromhex(
    "00000000"
    "0000000000000020000000000000000000000000"
    "0000000000000020000000000000000000000000"
    "0000000000000020000000000000000000000000"
    "0000000000000020000000000000000000000000"
    "0000000000000020000000000000000000000000"
    "0000000000000020000000000000000000000000"
)
WINDOWS_LED_EVENT_WAITING = bytes([LED_EX2]) + bytes.fromhex(
    "00710200"
    "ffff0000057f0020000000007f7f000000000000"
    "ffff0000057f0020000000007f7f000000000000"
    "ffff0000057f0020000000007f7f000000000000"
    "0000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000"
)
WINDOWS_LED_EVENT_FAILURE = bytes([LED_EX2]) + bytes.fromhex(
    "e8030000"
    "f4010000077f00207f7f00000000000000000000"
    "0000000000000020000000000000000000000000"
    "f4010000007f0020000000000000000000000000"
    "0000000000000020000000000000000000000000"
    "0000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000"
)
WINDOWS_LED_EVENT_REJECTED = bytes([LED_EX2]) + bytes.fromhex(
    "e8030000"
    "4b000000077f00207f7f00000000000000000000"
    "4b00000001000020000000000000000000000000"
    "4b000000017f0020000000000000000000000000"
    "4b00000001000020000000000000000000000000"
    "0000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000"
)


def build_static_red() -> bytes:
    """Move the three waiting frames from the white to the red LED channel."""
    command = bytearray(WINDOWS_LED_EVENT_WAITING)
    for index in range(3):
        offset = 5 + index * 20
        command[offset + 8 : offset + 10] = b"\x7f\x7f"
        command[offset + 12 : offset + 14] = b"\x00\x00"
    return bytes(command)


STATIC_RED_COMMAND = build_static_red()

for _command in (
    WINDOWS_LED_EVENT_OFF,
    WINDOWS_LED_EVENT_WAITING,
    WINDOWS_LED_EVENT_FAILURE,
    WINDOWS_LED_EVENT_REJECTED,
    STATIC_RED_COMMAND,
):
    if len(_command) != 125:
        raise AssertionError("Windows LED_EX2 command must be 125 bytes")


class LedMatrixError(PairingError):
    pass


def build_led_ex2(selector: int) -> bytes:
    if selector not in KNOWN_LED_SELECTORS:
        raise ValueError("LED selector was not observed in the Windows capture")
    command = bytes([LED_EX2, selector, 0x71, 0x02, 0x00])
    command += CAPTURED_LED_BLOCK * 6
    if len(command) != 125:
        raise AssertionError("LED_EX2 command must be 125 bytes")
    return command


def build_event_config(mask: int, *, windows_layout: bool) -> bytes:
    if mask not in (
        0,
        EVENT_FRAME_READY_MASK,
        EVENT_FINGER_DOWN_MASK | EVENT_FRAME_READY_MASK,
    ):
        raise ValueError("event mask is outside the LED matrix allowlist")
    slots = [0] * 8
    if windows_layout:
        slots[0] = mask
        slots[4] = mask
    else:
        slots = [mask] * 8
    return struct.pack("<B8II", EVENT_CONFIG, *slots, 0 if mask else 4)


def build_frame_acquire(parameter: int) -> bytes:
    if parameter not in (12, 4116):
        raise ValueError("frame parameter is outside the captured allowlist")
    return struct.pack(
        "<BIIHxBBBBB",
        FRAME_ACQUIRE,
        parameter,
        1,
        1,
        8,
        1,
        1,
        1,
        0,
    )


ALLOWED_LED_COMMANDS = frozenset(
    [
        *(build_led_ex2(value) for value in KNOWN_LED_SELECTORS),
        WINDOWS_LED_EVENT_OFF,
        WINDOWS_LED_EVENT_WAITING,
        WINDOWS_LED_EVENT_FAILURE,
        WINDOWS_LED_EVENT_REJECTED,
        STATIC_RED_COMMAND,
    ]
)
ALLOWED_EVENT_COMMANDS = frozenset(
    build_event_config(mask, windows_layout=layout)
    for mask in (
        0,
        EVENT_FRAME_READY_MASK,
        EVENT_FINGER_DOWN_MASK | EVENT_FRAME_READY_MASK,
    )
    for layout in (False, True)
)
ALLOWED_FRAME_COMMANDS = frozenset(build_frame_acquire(value) for value in (12, 4116))


def validate_application_command(command: bytes) -> None:
    if command in ALLOWED_LED_COMMANDS:
        return
    if command in ALLOWED_EVENT_COMMANDS:
        return
    if command in ALLOWED_FRAME_COMMANDS:
        return
    if command == bytes([FRAME_FINISH]):
        return
    raise LedMatrixError("application command is outside the bounded LED matrix")


class LedFlow:
    def __init__(self, communication: KensingtonTudorCommunication) -> None:
        self.communication = communication
        self.events_enabled = False
        self.frame_active = False
        self.led_touched = False
        self.cleanup_errors: list[str] = []

    def set_event_mask(self, mask: int, *, windows_layout: bool) -> None:
        response = self.communication.send_command(
            build_event_config(mask, windows_layout=windows_layout), 66
        )
        if len(response) != 66:
            raise LedMatrixError("EVENT_CONFIG returned an unexpected length")
        self.events_enabled = mask != 0

    def acquire_frame(self, parameter: int) -> None:
        command = build_frame_acquire(parameter)
        for attempt in range(3):
            response = self.communication.send_command(
                command, 2, check_response=False
            )
            if len(response) != 2:
                raise LedMatrixError("FRAME_ACQUIRE returned an unexpected length")
            status = int.from_bytes(response, "little")
            if status in SUCCESS_STATUSES:
                self.frame_active = True
                return
            if status != 0x6EA or attempt == 2:
                raise LedMatrixError(
                    f"FRAME_ACQUIRE failed with status 0x{status:04x}"
                )

    def send_led_command(self, command: bytes) -> None:
        response = self.communication.send_command(
            command, 2, check_response=False
        )
        if len(response) != 2:
            raise LedMatrixError("LED_EX2 returned an unexpected length")
        status = int.from_bytes(response, "little")
        if status not in SUCCESS_STATUSES:
            raise LedMatrixError(f"LED_EX2 failed with status 0x{status:04x}")
        self.led_touched = command != WINDOWS_LED_EVENT_OFF

    def send_led_program(
        self, command: bytes, *, repeats: int = 1, delay: float = 0.08
    ) -> None:
        for index in range(repeats):
            self.send_led_command(command)
            if index + 1 < repeats:
                time.sleep(delay)

    def send_led_burst(self, selectors: tuple[int, ...]) -> None:
        for selector in selectors:
            self.send_led_command(build_led_ex2(selector))
            time.sleep(0.08)

    def turn_led_off(self) -> None:
        if self.led_touched:
            self.send_led_command(WINDOWS_LED_EVENT_OFF)
            self.led_touched = False

    def cleanup(self) -> None:
        if self.led_touched:
            try:
                self.turn_led_off()
            except Exception as error:
                self.cleanup_errors.append(f"LED cleanup: {error}")
        if self.events_enabled:
            try:
                self.set_event_mask(0, windows_layout=True)
            except Exception as error:
                self.cleanup_errors.append(f"event cleanup: {error}")
        if self.frame_active:
            try:
                response = self.communication.send_command(bytes([FRAME_FINISH]), 2)
                if len(response) != 2:
                    raise LedMatrixError("FRAME_FINISH returned an unexpected length")
                self.frame_active = False
            except Exception as error:
                self.cleanup_errors.append(f"frame cleanup: {error}")


@dataclass(frozen=True)
class Idea:
    name: str
    start: Callable[[LedFlow], None]


def matrix_ideas() -> list[Idea]:
    ideas: list[Idea] = [
        Idea(
            "captured LED animation selector cycle",
            lambda flow: flow.send_led_burst(KNOWN_LED_SELECTORS * 5),
        )
    ]
    for selector in KNOWN_LED_SELECTORS:
        ideas.append(
            Idea(
                f"captured LED frame selector 0x{selector:02x}",
                lambda flow, value=selector: flow.send_led_burst((value,) * 24),
            )
        )
    ideas.extend(
        [
            Idea(
                "Windows verify capture plus LED animation",
                lambda flow: (
                    flow.set_event_mask(
                        EVENT_FRAME_READY_MASK, windows_layout=True
                    ),
                    flow.acquire_frame(4116),
                    flow.send_led_burst(KNOWN_LED_SELECTORS * 5),
                ),
            ),
            Idea(
                "Windows verify capture only",
                lambda flow: (
                    flow.set_event_mask(
                        EVENT_FRAME_READY_MASK, windows_layout=True
                    ),
                    flow.acquire_frame(4116),
                ),
            ),
            Idea(
                "Windows enroll capture only",
                lambda flow: (
                    flow.set_event_mask(
                        EVENT_FRAME_READY_MASK, windows_layout=True
                    ),
                    flow.acquire_frame(12),
                ),
            ),
            Idea(
                "legacy Linux repeated-mask capture",
                lambda flow: (
                    flow.set_event_mask(
                        EVENT_FRAME_READY_MASK, windows_layout=False
                    ),
                    flow.acquire_frame(4116),
                    flow.set_event_mask(
                        EVENT_FINGER_DOWN_MASK | EVENT_FRAME_READY_MASK,
                        windows_layout=False,
                    ),
                ),
            ),
        ]
    )
    return ideas


def red_matrix_ideas() -> list[Idea]:
    return [
        Idea(
            "exact Windows rejection event 5",
            lambda flow: flow.send_led_program(WINDOWS_LED_EVENT_REJECTED),
        ),
        Idea(
            "exact Windows failure event 3",
            lambda flow: flow.send_led_program(WINDOWS_LED_EVENT_FAILURE),
        ),
        Idea(
            "Windows rejection event 3x at 1.1-second cadence",
            lambda flow: flow.send_led_program(
                WINDOWS_LED_EVENT_REJECTED, repeats=3, delay=0.1
            ),
        ),
        Idea(
            "Windows failure event 6x at 0.65-second cadence",
            lambda flow: flow.send_led_program(
                WINDOWS_LED_EVENT_FAILURE, repeats=3, delay=0.2
            ),
        ),
        Idea(
            "Windows rejection event 6x at 0.35-second cadence",
            lambda flow: flow.send_led_program(
                WINDOWS_LED_EVENT_REJECTED, repeats=6, delay=0.35
            ),
        ),
        Idea(
            "static red using the Windows red LED channel",
            lambda flow: (
                flow.send_led_program(STATIC_RED_COMMAND),
                time.sleep(0.05),
                flow.send_led_program(WINDOWS_LED_EVENT_OFF),
                time.sleep(0.05),
                flow.send_led_program(STATIC_RED_COMMAND),
                time.sleep(0.05),
                flow.send_led_program(WINDOWS_LED_EVENT_OFF),
                time.sleep(0.05),
                flow.send_led_program(STATIC_RED_COMMAND),
                time.sleep(0.05),
                flow.send_led_program(WINDOWS_LED_EVENT_OFF),
                time.sleep(0.05),
                flow.send_led_program(STATIC_RED_COMMAND),
                time.sleep(0.05),
                flow.send_led_program(WINDOWS_LED_EVENT_OFF),
            ),
        ),
    ]


def find_usb_bus() -> int:
    buses: set[int] = set()
    for vendor_path in Path("/sys/bus/usb/devices").glob("*/idVendor"):
        device_path = vendor_path.parent
        try:
            if vendor_path.read_text().strip().lower() != f"{VID:04x}":
                continue
            if (device_path / "idProduct").read_text().strip().lower() != f"{PID:04x}":
                continue
            buses.add(int((device_path / "busnum").read_text().strip()))
        except (FileNotFoundError, PermissionError, ValueError):
            continue
    if len(buses) != 1:
        raise LedMatrixError(f"expected one VeriMark USB bus, found {len(buses)}")
    return buses.pop()


@contextmanager
def managed_usbmon_capture(path: Path) -> Iterator[int]:
    if not path.is_absolute():
        raise LedMatrixError("capture path must be absolute")
    if path.exists():
        raise LedMatrixError(f"refusing to overwrite existing capture: {path}")
    subprocess.run(["modprobe", "usbmon"], check=True)
    bus = find_usb_bus()
    old_umask = os.umask(0o077)
    try:
        process = subprocess.Popen(
            ["tcpdump", "-Z", "root", "-i", f"usbmon{bus}", "-w", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    finally:
        os.umask(old_umask)
    try:
        deadline = time.monotonic() + 4
        while not capture_is_active(path):
            if process.poll() is not None:
                raise LedMatrixError("tcpdump exited before capture became active")
            if time.monotonic() >= deadline:
                raise LedMatrixError("timed out starting private usbmon capture")
            time.sleep(0.05)
        if path.exists():
            path.chmod(0o600)
        yield bus
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait(timeout=5)
        if path.exists():
            path.chmod(0o600)


@contextmanager
def paused_fprintd() -> Iterator[bool]:
    was_active = subprocess.run(
        ["systemctl", "is-active", "--quiet", "fprintd.service"], check=False
    ).returncode == 0
    if was_active:
        subprocess.run(["systemctl", "stop", "fprintd.service"], check=True)
    try:
        yield was_active
    finally:
        if was_active:
            subprocess.run(["systemctl", "start", "fprintd.service"], check=False)


def command_counts(commands: list[int]) -> dict[str, int]:
    return {
        f"0x{opcode:02x}": count
        for opcode, count in sorted(Counter(commands).items())
    }


def execute_matrix(
    capture_path: Path, *, red_mode: bool = False
) -> tuple[dict[str, object], bool]:
    report: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "capture_file": str(capture_path),
        "pair_attempts": 0,
        "enrollment_attempts": 0,
        "database_writes": 0,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
        "pairing_material_logged": False,
        "protocol_payload_logged": False,
        "matrix_mode": "red" if red_mode else "white",
        "ideas": [],
    }
    transport: LibusbPairingTransport | None = None
    try:
        bundle = load_pairing_bundle()
        tudor = load_pinned_tudor()
        pairing = tudor_pairing(tudor, bundle)
        with managed_usbmon_capture(capture_path) as bus:
            report["usbmon_bus"] = bus
            report["capture_active_before_usb"] = capture_is_active(capture_path)
            with paused_fprintd() as fprintd_was_active:
                report["fprintd_was_active"] = fprintd_was_active
                with LibusbPairingTransport() as transport:
                    if transport.remote_tls_status():
                        raise LedMatrixError(
                            "remote TLS is already active; refusing automatic clearance"
                        )
                    communication = KensingtonTudorCommunication(
                        transport,
                        allowed_application_commands=ALLOWED_APPLICATION_COMMANDS,
                        application_command_validator=validate_application_command,
                    )
                    remote_key = tudor.tls.TlsEccRemoteKey(
                        pairing.priv_key, pairing.host_cert, pairing.sensor_cert
                    )
                    session = tudor.tls.TlsSession(communication, remote_key)
                    operation_error: BaseException | None = None
                    try:
                        session.establish()
                        if not session.established:
                            raise LedMatrixError("TLS session was not established")
                        report["session_established"] = True
                        communication.set_tls_session(session)
                        ideas = red_matrix_ideas() if red_mode else matrix_ideas()
                        for index, idea in enumerate(ideas, 1):
                            result: dict[str, object] = {"name": idea.name}
                            flow = LedFlow(communication)
                            print(
                                f"\n[{index}/{len(ideas)}] {idea.name}\n"
                                "Watch the reader now...",
                                file=sys.stderr,
                                flush=True,
                            )
                            try:
                                idea.start(flow)
                                time.sleep(1.2)
                                prompt = (
                                    "Did this produce a usable red reaction? [y/N/q]: "
                                    if red_mode
                                    else "Did the white LED light? [y/N/q]: "
                                )
                                answer = input(prompt).strip().lower()
                                result["led_observed"] = answer == "y"
                                result["quit_requested"] = answer == "q"
                            except Exception as error:
                                result["error"] = str(error) or type(error).__name__
                                result["led_observed"] = False
                            finally:
                                flow.cleanup()
                                result["cleanup_errors"] = flow.cleanup_errors
                            report["ideas"].append(result)  # type: ignore[union-attr]
                            if result.get("led_observed"):
                                report["winning_idea"] = idea.name
                                break
                            if result.get("quit_requested"):
                                report["cancelled_by_user"] = True
                                break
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
                                    report["tls_close_error"] = str(error)
                        report["application_command_counts"] = command_counts(
                            communication.application_commands
                        )
                    if operation_error is not None:
                        if isinstance(operation_error, KeyboardInterrupt):
                            raise LedMatrixError("LED matrix cancelled by user")
                        raise operation_error
                    report["final_remote_tls_established"] = (
                        transport.remote_tls_status()
                    )
            report["capture_active_after_matrix"] = capture_is_active(capture_path)
        report["capture_stopped"] = not capture_is_active(capture_path)
        report["hid_kernel_active_after"] = transport.hid_kernel_active_after
        report["transfer_count"] = transport.transfer_count
        report["pair_attempts"] = transport.pair_attempts
        if transport.hid_kernel_active_after != 1:
            raise LedMatrixError("MI_00 was not left kernel-owned")
        if report.get("final_remote_tls_established") is not False:
            raise LedMatrixError("sensor TLS state was not cleanly closed")
        report["led_observed"] = "winning_idea" in report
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


def dry_run_report() -> dict[str, object]:
    return {
        "dry_run": True,
        "usb_opened": False,
        "pairing_read": False,
        "idea_count": len(matrix_ideas()),
        "red_idea_count": len(red_matrix_ideas()),
        "observed_led_selectors": [f"0x{value:02x}" for value in KNOWN_LED_SELECTORS],
        "allowed_commands": [
            "0x39 LED_EX2 captured 125-byte shape",
            "0x80 FRAME_ACQUIRE parameters 12 and 4116 only",
            "0x81 FRAME_FINISH",
            "0x86 EVENT_CONFIG bounded frame masks only",
        ],
        "forbidden": [
            "pairing, enrollment, identify, and database operations",
            "USB reset, configuration, MI_00 access, or driver detach",
            "ownership, storage, firmware, or bootloader operations",
        ],
        "approval_token": APPROVAL_TOKEN,
        "red_approval_token": RED_APPROVAL_TOKEN,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--execute-led-matrix", action="store_true")
    mode.add_argument("--execute-red-led-matrix", action="store_true")
    parser.add_argument("--approval-token")
    parser.add_argument("--capture-file", type=Path)
    args = parser.parse_args()

    if not args.execute_led_matrix and not args.execute_red_led_matrix:
        print(json.dumps(dry_run_report(), indent=2, sort_keys=True))
        return 0
    expected_token = (
        RED_APPROVAL_TOKEN if args.execute_red_led_matrix else APPROVAL_TOKEN
    )
    if args.approval_token != expected_token:
        parser.error(f"--approval-token must be {expected_token}")
    if os.geteuid() != 0:
        parser.error("live LED matrix must run as root")
    capture_path = args.capture_file or Path(
        f"/tmp/verimark-led-matrix-{os.getpid()}.pcap"
    )
    report, success = execute_matrix(
        capture_path, red_mode=args.execute_red_led_matrix
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
