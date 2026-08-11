from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verimark_pair
import verimark_tls_smoke
import verimark_verify


class FakeVerificationCommunication:
    def __init__(
        self,
        *,
        result: str = "match",
        event_error: Exception | None = None,
    ) -> None:
        self.result = result
        self.event_error = event_error
        self.commands: list[bytes] = []

    def send_command(
        self,
        command: bytes,
        response_size: int,
        timeout: int = 2000,
        raw: bool = False,
        check_response: bool = True,
    ) -> bytes:
        del response_size, timeout, raw, check_response
        self.commands.append(command)
        opcode = command[0]
        if opcode == verimark_verify.EVENT_CONFIG:
            return bytes(66)
        if opcode in (verimark_verify.FRAME_ACQUIRE, verimark_verify.FRAME_FINISH):
            return b"\0\0"
        if opcode == verimark_verify.EVENT_READ:
            events = bytes([verimark_verify.EVENT_FINGER_DOWN]) + bytes(11)
            events += bytes([verimark_verify.EVENT_FRAME_READY]) + bytes(11)
            return struct.pack("<HHH", 0, 2, 0) + events
        if opcode == verimark_verify.IDENTIFY:
            if self.result == "nonmatch":
                return verimark_verify.STATUS_MATCH_FAILED.to_bytes(2, "little")
            response = bytearray(74)
            response[18:30] = struct.pack("<3I", 36, 0, 8)
            response[30:34] = (1).to_bytes(4, "little")
            return bytes(response)
        raise AssertionError(f"unexpected opcode 0x{opcode:02x}")

    def get_event_data(self) -> bytes:
        if self.event_error is not None:
            raise self.event_error
        return bytes(6) + b"\x01"


class VerificationFlowTests(unittest.TestCase):
    def test_match_is_redacted_and_uses_only_the_five_allowed_opcodes(self) -> None:
        communication = FakeVerificationCommunication(result="match")
        flow = verimark_verify.VerificationFlow(communication)  # type: ignore[arg-type]

        result = flow.capture_and_identify(prompt=lambda: None)

        self.assertEqual(result, {"actual_result": "match"})
        opcodes = {command[0] for command in communication.commands}
        self.assertLessEqual(opcodes, verimark_verify.ALLOWED_APPLICATION_COMMANDS)
        self.assertIn(verimark_verify.IDENTIFY, opcodes)
        self.assertNotIn(0x9D, opcodes)
        self.assertFalse(flow.events_enabled)
        self.assertFalse(flow.frame_active)
        self.assertEqual(flow.cleanup_errors, [])
        self.assertNotIn("score", str(result).lower())
        self.assertNotIn("identifier", str(result).lower())

    def test_nonmatch_status_is_reported_without_identifiers(self) -> None:
        communication = FakeVerificationCommunication(result="nonmatch")
        flow = verimark_verify.VerificationFlow(communication)  # type: ignore[arg-type]

        result = flow.capture_and_identify(prompt=lambda: None)

        self.assertEqual(result["actual_result"], "nonmatch")

    def test_pending_events_are_drained_without_waiting_for_another_interrupt(self) -> None:
        class SplitEventCommunication(FakeVerificationCommunication):
            def __init__(self) -> None:
                super().__init__()
                self.event_reads = 0
                self.interrupt_reads = 0

            def send_command(
                self,
                command: bytes,
                response_size: int,
                **kwargs: object,
            ) -> bytes:
                if command[0] != verimark_verify.EVENT_READ:
                    return super().send_command(command, response_size, **kwargs)
                self.commands.append(command)
                self.event_reads += 1
                event_type = (
                    verimark_verify.EVENT_FINGER_DOWN
                    if self.event_reads == 1
                    else verimark_verify.EVENT_FRAME_READY
                )
                pending = 1 if self.event_reads == 1 else 0
                return (
                    struct.pack("<HHH", 0, 1, pending)
                    + bytes([event_type])
                    + bytes(11)
                )

            def get_event_data(self) -> bytes:
                self.interrupt_reads += 1
                return super().get_event_data()

        communication = SplitEventCommunication()
        flow = verimark_verify.VerificationFlow(communication)  # type: ignore[arg-type]

        result = flow.capture_and_identify(prompt=lambda: None)

        self.assertEqual(result["actual_result"], "match")
        self.assertEqual(communication.event_reads, 2)
        self.assertEqual(communication.interrupt_reads, 1)

    def test_zero_timeout_sends_no_event_read(self) -> None:
        communication = FakeVerificationCommunication()
        flow = verimark_verify.VerificationFlow(communication)  # type: ignore[arg-type]

        with self.assertRaisesRegex(verimark_verify.VerificationError, "timed out"):
            flow.wait_for_frame(timeout_seconds=0)

        self.assertEqual(communication.commands, [])

    def test_error_still_disables_events_and_finishes_frame(self) -> None:
        communication = FakeVerificationCommunication(
            event_error=verimark_verify.VerificationError("event failure")
        )
        flow = verimark_verify.VerificationFlow(communication)  # type: ignore[arg-type]

        with self.assertRaisesRegex(verimark_verify.VerificationError, "event failure"):
            flow.capture_and_identify(prompt=lambda: None)

        opcodes = [command[0] for command in communication.commands]
        self.assertEqual(
            opcodes[-2:],
            [verimark_verify.EVENT_CONFIG, verimark_verify.FRAME_FINISH],
        )
        self.assertFalse(flow.events_enabled)
        self.assertFalse(flow.frame_active)

    def test_dry_run_does_not_open_usb_or_read_pairing(self) -> None:
        report = verimark_verify.dry_run_report()
        self.assertTrue(report["dry_run"])
        self.assertFalse(report["usb_opened"])
        self.assertFalse(report["pairing_read"])
        self.assertEqual(len(report["allowed_application_commands"]), 5)
        self.assertNotIn("0x9d IMAGE_METRICS", report["allowed_application_commands"])
        self.assertIn("enrollment opcode 0x96", report["forbidden"])


class VerificationFacadeTests(unittest.TestCase):
    def test_facade_wraps_allowlisted_command_and_rejects_every_other_opcode(self) -> None:
        class FakeTransport:
            def __init__(self) -> None:
                self.commands: list[bytes] = []

            def send_command(self, command: bytes, response_size: int) -> bytes:
                del response_size
                self.commands.append(command)
                return b"encrypted response"

            def interrupt_in(self) -> bytes:
                return bytes(8)

        class FakeSession:
            def wrap(self, command: bytes) -> bytes:
                return b"wrapped:" + command

            def unwrap(self, response: bytes) -> bytes:
                self.response = response
                return b"\0\0"

        transport = FakeTransport()
        communication = verimark_tls_smoke.KensingtonTudorCommunication(
            transport,  # type: ignore[arg-type]
            allowed_application_commands=verimark_verify.ALLOWED_APPLICATION_COMMANDS,
            allow_interrupt_events=True,
        )
        communication.set_tls_session(FakeSession())

        self.assertEqual(
            communication.send_command(bytes([verimark_verify.FRAME_FINISH]), 2),
            b"\0\0",
        )
        self.assertEqual(transport.commands, [b"wrapped:\x81"])
        self.assertEqual(
            communication.application_commands,
            [verimark_verify.FRAME_FINISH],
        )
        self.assertEqual(communication.get_event_data(), bytes(8))

        for opcode in set(range(256)) - verimark_verify.ALLOWED_APPLICATION_COMMANDS:
            with self.assertRaises(verimark_pair.PairingError):
                communication.send_command(bytes([opcode]), 2)
        self.assertEqual(len(transport.commands), 1)


if __name__ == "__main__":
    unittest.main()
