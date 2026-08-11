from __future__ import annotations

import json
import stat
import struct
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verimark_enroll
import verimark_tls_smoke


FINAL_TEMPLATE_ID = bytes.fromhex("00112233445566778899aabbccddeeff")


class FakeEnrollmentCommunication:
    def __init__(
        self,
        *,
        never_complete: bool = False,
        event_error: Exception | None = None,
    ) -> None:
        self.never_complete = never_complete
        self.event_error = event_error
        self.commands: list[bytes] = []
        self.event_mask = 0
        self.add_image_count = 0

    def send_command(
        self,
        command: bytes,
        response_size: int,
        timeout: int = 2000,
        raw: bool = False,
        check_response: bool = True,
    ) -> bytes:
        del response_size, timeout, raw, check_response
        verimark_enroll.validate_enrollment_command(command)
        self.commands.append(command)
        opcode = command[0]
        if opcode == verimark_enroll.EVENT_CONFIG:
            self.event_mask = int.from_bytes(command[1:5], "little")
            return bytes(66)
        if opcode == verimark_enroll.EVENT_READ:
            if self.event_mask == 1 << verimark_enroll.EVENT_FINGER_UP:
                event_types = [verimark_enroll.EVENT_FINGER_UP]
            elif self.event_mask == (
                (1 << verimark_enroll.EVENT_FINGER_DOWN)
                | (1 << verimark_enroll.EVENT_FRAME_READY)
            ):
                event_types = [
                    verimark_enroll.EVENT_FINGER_DOWN,
                    verimark_enroll.EVENT_FRAME_READY,
                ]
            else:
                raise AssertionError("unexpected event mask")
            events = b"".join(
                bytes([event_type]) + bytes(11) for event_type in event_types
            )
            return struct.pack("<HHH", 0, len(event_types), 0) + events
        if opcode in (verimark_enroll.FRAME_ACQUIRE, verimark_enroll.FRAME_FINISH):
            return b"\0\0"
        if opcode != verimark_enroll.ENROLL:
            raise AssertionError(f"unexpected opcode 0x{opcode:02x}")
        subcommand = int.from_bytes(command[1:5], "little")
        if subcommand == verimark_enroll.ENROLL_START:
            return bytes(6)
        if subcommand == verimark_enroll.ENROLL_ADD_IMAGE:
            self.add_image_count += 1
            progress = 0 if self.never_complete else 50 * self.add_image_count
            progress = min(progress, 100)
            response = bytearray(82)
            response[2:18] = FINAL_TEMPLATE_ID
            response[18:22] = (60).to_bytes(4, "little")
            stats = memoryview(response)[22:82]
            stats[2:4] = progress.to_bytes(2, "little")
            stats[20:24] = (80).to_bytes(4, "little")
            if self.never_complete:
                stats[24:28] = (1).to_bytes(4, "little")
                stats[28:32] = (1).to_bytes(4, "little")
            stats[36:40] = (
                0 if self.never_complete else self.add_image_count
            ).to_bytes(4, "little")
            return bytes(response)
        if subcommand in (
            verimark_enroll.ENROLL_COMMIT,
            verimark_enroll.ENROLL_FINISH,
        ):
            return b"\0\0"
        raise AssertionError(f"unexpected enrollment subcommand {subcommand}")

    def get_event_data(self) -> bytes:
        if self.event_error is not None:
            raise self.event_error
        return bytes(6) + b"\x01"


class EnrollmentTests(unittest.TestCase):
    def test_successful_enrollment_commits_once_and_records_private_id(self) -> None:
        communication = FakeEnrollmentCommunication()
        user_id = verimark_enroll.generate_linux_user_id(
            enrollment_date=date(2026, 8, 11), random_id="A1B2C3D4"
        )
        prompts: list[str] = []
        persistent_checks = 0

        def before_write() -> None:
            nonlocal persistent_checks
            persistent_checks += 1

        with tempfile.TemporaryDirectory() as directory:
            store = verimark_enroll.SecureEnrollmentStore(
                Path(directory) / "private", require_root=False
            )
            store.validate_empty()
            flow = verimark_enroll.EnrollmentFlow(
                communication,  # type: ignore[arg-type]
                store,
                user_id,
                before_persistent_write=before_write,
            )

            result = flow.run(prompt=prompts.append)

            self.assertEqual(result["capture_attempts"], 2)
            self.assertEqual(result["accepted_samples"], 2)
            self.assertTrue(result["template_persisted"])
            self.assertEqual(flow.commit_attempts, 1)
            self.assertTrue(flow.commit_succeeded)
            self.assertEqual(flow.finish_attempts, 1)
            self.assertEqual(persistent_checks, 1)
            self.assertFalse(store.pending_path.exists())
            self.assertTrue(store.enrollment_path.exists())
            self.assertEqual(
                stat.S_IMODE(store.enrollment_path.stat().st_mode), 0o600
            )
            record = json.loads(store.enrollment_path.read_text())
            self.assertEqual(record["state"], "committed")
            self.assertEqual(record["template_id"], FINAL_TEMPLATE_ID.hex())
            self.assertNotIn(FINAL_TEMPLATE_ID.hex(), str(result))
            self.assertNotIn(user_id.hex(), str(result))

        subcommands = [
            int.from_bytes(command[1:5], "little")
            for command in communication.commands
            if command[0] == verimark_enroll.ENROLL
        ]
        self.assertEqual(
            subcommands,
            [
                verimark_enroll.ENROLL_START,
                verimark_enroll.ENROLL_ADD_IMAGE,
                verimark_enroll.ENROLL_ADD_IMAGE,
                verimark_enroll.ENROLL_COMMIT,
                verimark_enroll.ENROLL_FINISH,
            ],
        )
        self.assertTrue(any("lift" in prompt for prompt in prompts))
        self.assertTrue(any("touch" in prompt for prompt in prompts))

    def test_attempt_limit_finishes_transient_session_without_commit(self) -> None:
        communication = FakeEnrollmentCommunication(never_complete=True)
        user_id = verimark_enroll.generate_linux_user_id(random_id="00000001")
        with tempfile.TemporaryDirectory() as directory:
            store = verimark_enroll.SecureEnrollmentStore(
                Path(directory) / "private", require_root=False
            )
            store.validate_empty()
            flow = verimark_enroll.EnrollmentFlow(
                communication, store, user_id  # type: ignore[arg-type]
            )

            with self.assertRaisesRegex(verimark_enroll.EnrollmentError, "within 2"):
                flow.run(prompt=lambda _message: None, max_attempts=2)

            self.assertEqual(flow.commit_attempts, 0)
            self.assertEqual(flow.finish_attempts, 1)
            self.assertTrue(flow.enrollment_finished)
            self.assertFalse(store.pending_path.exists())
            self.assertFalse(store.enrollment_path.exists())

    def test_pending_record_blocks_ambiguous_second_enrollment(self) -> None:
        user_id = verimark_enroll.generate_linux_user_id(random_id="00000002")
        with tempfile.TemporaryDirectory() as directory:
            store = verimark_enroll.SecureEnrollmentStore(
                Path(directory) / "private", require_root=False
            )
            store.validate_empty()
            store.save_pending(FINAL_TEMPLATE_ID, user_id, 0)

            with self.assertRaisesRegex(verimark_enroll.EnrollmentError, "recovery"):
                store.validate_empty()

            self.assertEqual(stat.S_IMODE(store.pending_path.stat().st_mode), 0o600)

    def test_event_error_disables_events_and_finishes_enrollment_once(self) -> None:
        communication = FakeEnrollmentCommunication(
            event_error=verimark_enroll.EnrollmentError("event failed")
        )
        user_id = verimark_enroll.generate_linux_user_id(random_id="00000004")
        with tempfile.TemporaryDirectory() as directory:
            store = verimark_enroll.SecureEnrollmentStore(
                Path(directory) / "private", require_root=False
            )
            store.validate_empty()
            flow = verimark_enroll.EnrollmentFlow(
                communication, store, user_id  # type: ignore[arg-type]
            )

            with self.assertRaisesRegex(
                verimark_enroll.EnrollmentError, "event failed"
            ):
                flow.run(prompt=lambda _message: None)

            self.assertEqual(flow.finish_attempts, 1)
            self.assertTrue(flow.enrollment_finished)
            self.assertFalse(flow.events_enabled)
            self.assertEqual(flow.cleanup_errors, [])
            self.assertFalse(store.pending_path.exists())

    def test_commit_container_and_command_validator_reject_other_shapes(self) -> None:
        user_id = verimark_enroll.generate_linux_user_id(random_id="00000003")
        container = verimark_enroll.build_commit_container(
            FINAL_TEMPLATE_ID, user_id
        )
        valid = struct.pack(
            "<BIII",
            verimark_enroll.ENROLL,
            verimark_enroll.ENROLL_COMMIT,
            0,
            len(container),
        ) + container
        verimark_enroll.validate_enrollment_command(valid)

        invalid_commands = [
            bytes([verimark_enroll.ENROLL]) + (9).to_bytes(4, "little"),
            valid[:-1],
            struct.pack(
                "<BIIHxBBBBB",
                verimark_enroll.FRAME_ACQUIRE,
                4116,
                1,
                1,
                8,
                1,
                1,
                1,
                0,
            ),
            bytes([0xA5]),
        ]
        for command in invalid_commands:
            with self.subTest(command=command[:5].hex()):
                with self.assertRaises(verimark_enroll.EnrollmentError):
                    verimark_enroll.validate_enrollment_command(command)

    def test_dry_run_does_not_open_usb_or_attempt_persistent_write(self) -> None:
        report = verimark_enroll.dry_run_report()
        self.assertTrue(report["dry_run"])
        self.assertFalse(report["usb_opened"])
        self.assertFalse(report["pairing_read"])
        self.assertFalse(report["persistent_write_attempted"])
        self.assertEqual(report["maximum_capture_attempts"], 20)
        self.assertIn("0x96 ENROLL", report["allowed_application_commands"][-1])

    def test_live_facade_invokes_shape_validator_before_transport(self) -> None:
        class FakeTransport:
            def __init__(self) -> None:
                self.commands: list[bytes] = []

            def send_command(self, command: bytes, response_size: int) -> bytes:
                del response_size
                self.commands.append(command)
                return b"encrypted response"

        class FakeSession:
            def wrap(self, command: bytes) -> bytes:
                return b"wrapped:" + command

            def unwrap(self, response: bytes) -> bytes:
                del response
                return b"\0\0"

        transport = FakeTransport()
        communication = verimark_tls_smoke.KensingtonTudorCommunication(
            transport,  # type: ignore[arg-type]
            allowed_application_commands=verimark_enroll.ALLOWED_APPLICATION_COMMANDS,
            application_command_validator=verimark_enroll.validate_enrollment_command,
        )
        communication.set_tls_session(FakeSession())

        malformed = struct.pack(
            "<BIIHxBBBBB",
            verimark_enroll.FRAME_ACQUIRE,
            4116,
            1,
            1,
            8,
            1,
            1,
            1,
            0,
        )
        with self.assertRaises(verimark_enroll.EnrollmentError):
            communication.send_command(malformed, 2)
        self.assertEqual(transport.commands, [])

        communication.send_command(bytes([verimark_enroll.FRAME_FINISH]), 2)
        self.assertEqual(transport.commands, [b"wrapped:\x81"])


if __name__ == "__main__":
    unittest.main()
