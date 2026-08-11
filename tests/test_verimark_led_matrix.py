from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verimark_led_matrix


class LedMatrixTests(unittest.TestCase):
    def test_reconstructed_led_command_matches_committed_capture_prefix(self) -> None:
        command = verimark_led_matrix.build_led_ex2(0)
        captured_prefix = bytes.fromhex(
            "3900710200ffff0000057f0020000000007f7f000000000000"
            "ffff0000057f0020000000"
        )

        self.assertEqual(len(command), 125)
        self.assertTrue(command.startswith(captured_prefix))
        blocks = [command[5 + index * 20 : 25 + index * 20] for index in range(6)]
        self.assertEqual(blocks, [verimark_led_matrix.CAPTURED_LED_BLOCK] * 6)

    def test_only_captured_led_selectors_are_accepted(self) -> None:
        for selector in verimark_led_matrix.KNOWN_LED_SELECTORS:
            verimark_led_matrix.validate_application_command(
                verimark_led_matrix.build_led_ex2(selector)
            )
        with self.assertRaises(ValueError):
            verimark_led_matrix.build_led_ex2(1)
        mutated = bytearray(verimark_led_matrix.build_led_ex2(0))
        mutated[-1] = 1
        with self.assertRaises(verimark_led_matrix.LedMatrixError):
            verimark_led_matrix.validate_application_command(bytes(mutated))

    def test_exact_windows_led_events_are_bounded_and_have_expected_channels(self) -> None:
        commands = (
            verimark_led_matrix.WINDOWS_LED_EVENT_OFF,
            verimark_led_matrix.WINDOWS_LED_EVENT_WAITING,
            verimark_led_matrix.WINDOWS_LED_EVENT_FAILURE,
            verimark_led_matrix.WINDOWS_LED_EVENT_REJECTED,
            verimark_led_matrix.STATIC_RED_COMMAND,
        )
        for command in commands:
            self.assertEqual(len(command), 125)
            self.assertEqual(command[0], verimark_led_matrix.LED_EX2)
            verimark_led_matrix.validate_application_command(command)

        self.assertEqual(
            verimark_led_matrix.WINDOWS_LED_EVENT_REJECTED[:25].hex(),
            "39e80300004b000000077f00207f7f00000000000000000000",
        )
        self.assertEqual(verimark_led_matrix.STATIC_RED_COMMAND[13:15], b"\x7f\x7f")
        self.assertEqual(verimark_led_matrix.STATIC_RED_COMMAND[17:19], b"\x00\x00")
        for index in range(6):
            self.assertEqual(
                verimark_led_matrix.WINDOWS_LED_EVENT_OFF[12 + index * 20],
                0x20,
            )

    def test_windows_event_layout_uses_slots_zero_and_four(self) -> None:
        command = verimark_led_matrix.build_event_config(
            verimark_led_matrix.EVENT_FRAME_READY_MASK,
            windows_layout=True,
        )
        unpacked = struct.unpack("<B8II", command)
        self.assertEqual(unpacked[0], verimark_led_matrix.EVENT_CONFIG)
        self.assertEqual(
            unpacked[1:9],
            (
                verimark_led_matrix.EVENT_FRAME_READY_MASK,
                0,
                0,
                0,
                verimark_led_matrix.EVENT_FRAME_READY_MASK,
                0,
                0,
                0,
            ),
        )
        self.assertEqual(unpacked[9], 0)

    def test_frame_commands_are_exactly_the_two_captured_shapes(self) -> None:
        self.assertEqual(
            verimark_led_matrix.build_frame_acquire(12).hex(),
            "800c000000010000000100000801010100",
        )
        self.assertEqual(
            verimark_led_matrix.build_frame_acquire(4116).hex(),
            "8014100000010000000100000801010100",
        )
        with self.assertRaises(ValueError):
            verimark_led_matrix.build_frame_acquire(13)

    def test_dry_run_is_non_live_and_lists_all_ideas(self) -> None:
        report = verimark_led_matrix.dry_run_report()
        self.assertTrue(report["dry_run"])
        self.assertFalse(report["usb_opened"])
        self.assertFalse(report["pairing_read"])
        self.assertEqual(report["idea_count"], 10)
        self.assertEqual(report["red_idea_count"], 6)
        self.assertIn("pairing", str(report["forbidden"]))


if __name__ == "__main__":
    unittest.main()
