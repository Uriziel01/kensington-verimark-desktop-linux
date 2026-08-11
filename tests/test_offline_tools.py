#!/usr/bin/env python3
"""Small standard-library tests for the offline safety tooling."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
import struct
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import verimark_pcap  # noqa: E402
import verimark_session_report  # noqa: E402


def usbmon_packet(
    *,
    event: bytes,
    packet_id: int,
    endpoint: int,
    device_address: int,
    bus: int,
    status: int,
    length: int,
    setup: bytes = b"\0" * 8,
    payload: bytes = b"",
    transfer_type: int | None = None,
) -> bytes:
    header = bytearray(64)
    struct.pack_into("<Q", header, 0, packet_id)
    header[8] = event[0]
    header[9] = transfer_type if transfer_type is not None else (2 if endpoint in (0, 0x80) else 1)
    header[10] = endpoint
    header[11] = device_address
    struct.pack_into("<H", header, 12, bus)
    struct.pack_into("<I", header, 16, 1_700_000_000)
    struct.pack_into("<I", header, 24, 123456)
    struct.pack_into("<iII", header, 28, status, length, len(payload))
    header[40:48] = setup
    return bytes(header) + payload


def pcap(records: list[bytes]) -> bytes:
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 220))
    for index, record in enumerate(records):
        output.extend(struct.pack("<IIII", 1, index, len(record), len(record)))
        output.extend(record)
    return bytes(output)


def usbpcap_packet(
    *,
    packet_id: int,
    endpoint: int,
    transfer_number: int,
    info: int,
    stage: int,
    setup: bytes = b"",
    payload: bytes = b"",
    status: int = 0,
    bus: int = 1,
    device_address: int = 23,
) -> bytes:
    body = setup + payload if stage == 0 and transfer_number == 2 else payload
    header_length = 28 if transfer_number == 2 else 27
    header = bytearray(header_length)
    struct.pack_into("<H", header, 0, header_length)
    struct.pack_into("<Q", header, 2, packet_id)
    struct.pack_into("<i", header, 10, status)
    struct.pack_into("<H", header, 14, 2)
    header[16] = info
    struct.pack_into("<H", header, 17, bus)
    struct.pack_into("<H", header, 19, device_address)
    header[21] = endpoint
    header[22] = transfer_number
    struct.pack_into("<I", header, 23, len(body))
    if transfer_number == 2:
        header[27] = stage
    return bytes(header) + body


def pcapng(records: list[bytes]) -> bytes:
    def block(block_type: int, body: bytes) -> bytes:
        padded = body + b"\0" * ((-len(body)) % 4)
        length = 12 + len(padded)
        return struct.pack("<II", block_type, length) + padded + struct.pack("<I", length)

    section = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb = struct.pack("<HHi", 249, 0, 65535) + struct.pack("<HHB", 9, 1, 6) + b"\0" * 3 + struct.pack("<HH", 0, 0)
    output = bytearray(block(0x0A0D0D0A, section))
    output.extend(block(1, idb))
    for index, record in enumerate(records):
        padded = record + b"\0" * ((-len(record)) % 4)
        epb = struct.pack("<IIIII", 0, 0, index + 1, len(record), len(record)) + padded
        output.extend(block(6, epb))
    return bytes(output)


class OfflinePcapTests(unittest.TestCase):
    def test_control_submit_and_complete_are_correlated(self) -> None:
        setup = struct.pack("<BBHHH", 0x80, 6, 0x0100, 0, 18)
        descriptor = bytes([18, 1, 0, 2, 0, 0, 0, 8, 0x7D, 0x04, 0xF2, 0x00]) + b"\0" * 6
        raw = pcap(
            [
                usbmon_packet(event=b"S", packet_id=7, endpoint=0x80, device_address=23, bus=1, status=-115, length=18, setup=setup),
                usbmon_packet(event=b"C", packet_id=7, endpoint=0x80, device_address=23, bus=1, status=0, length=18, payload=descriptor),
            ]
        )
        _linktype, packets = verimark_pcap.parse_pcap(BytesIO(raw))
        records, identities = verimark_pcap.correlate(packets)
        self.assertEqual(records[1]["control_setup"]["bRequest"], "0x06")
        self.assertEqual(identities[(1, 23)], {"vid": 0x047D, "pid": 0x00F2})
        self.assertEqual(len(records[1]["payload_sha256"]), 64)

    def test_timeout_and_cancel_status_are_preserved(self) -> None:
        raw = pcap(
            [
                usbmon_packet(event=b"C", packet_id=1, endpoint=0x81, device_address=23, bus=1, status=-110, length=38),
                usbmon_packet(event=b"E", packet_id=2, endpoint=0x81, device_address=23, bus=1, status=-104, length=38),
            ]
        )
        _linktype, packets = verimark_pcap.parse_pcap(BytesIO(raw))
        records, _identities = verimark_pcap.correlate(packets)
        self.assertEqual(records[0]["status_name"], "ETIMEDOUT")
        self.assertEqual(records[1]["status_name"], "ECONNRESET")

    def test_address_reuse_keeps_identity_with_the_new_usb_address(self) -> None:
        descriptor_setup = struct.pack("<BBHHH", 0x80, 6, 0x0100, 0, 18)
        descriptor = bytes([18, 1, 0, 2, 0, 0, 0, 8, 0x7D, 0x04, 0xF2, 0x00]) + b"\0" * 6
        set_address = struct.pack("<BBHHH", 0x00, 5, 5, 0, 0)
        raw = pcap(
            [
                usbmon_packet(event=b"S", packet_id=1, endpoint=0x80, device_address=23, bus=1, status=-115, length=18, setup=descriptor_setup),
                usbmon_packet(event=b"C", packet_id=1, endpoint=0x80, device_address=23, bus=1, status=0, length=18, payload=descriptor),
                usbmon_packet(event=b"S", packet_id=2, endpoint=0x00, device_address=23, bus=1, status=-115, length=0, setup=set_address),
                usbmon_packet(event=b"C", packet_id=2, endpoint=0x00, device_address=23, bus=1, status=0, length=0),
                usbmon_packet(event=b"C", packet_id=3, endpoint=0x83, device_address=5, bus=1, status=0, length=8, payload=b"event\0\0\0", transfer_type=1),
            ]
        )
        _linktype, packets = verimark_pcap.parse_pcap(BytesIO(raw))
        records, identities = verimark_pcap.correlate(packets)
        self.assertNotIn((1, 23), identities)
        self.assertEqual(identities[(1, 5)], {"vid": 0x047D, "pid": 0x00F2})
        self.assertEqual(records[-1]["usb_identity"]["pid"], 0x00F2)

    def test_payload_is_hash_only_unless_explicitly_enabled(self) -> None:
        raw = pcap([usbmon_packet(event=b"C", packet_id=1, endpoint=0x83, device_address=23, bus=1, status=0, length=3, payload=b"abc", transfer_type=1)])
        _linktype, packets = verimark_pcap.parse_pcap(BytesIO(raw))
        redacted, _identities = verimark_pcap.correlate(packets)
        detailed, _identities = verimark_pcap.correlate(packets, include_payload=True)
        self.assertNotIn("payload_hex", redacted[0])
        self.assertEqual(detailed[0]["payload_hex"], "616263")

    def test_usbcap_pcapng_control_correlation_and_ntstatus(self) -> None:
        setup = struct.pack("<BBHHH", 0x80, 6, 0x0100, 0, 18)
        descriptor = bytes([18, 1, 0, 2, 0, 0, 0, 8, 0x7D, 0x04, 0xF2, 0x00]) + b"\0" * 6
        raw = pcapng(
            [
                usbpcap_packet(packet_id=7, endpoint=0x80, transfer_number=2, info=0, stage=0, setup=setup),
                usbpcap_packet(packet_id=7, endpoint=0x80, transfer_number=2, info=1, stage=3, payload=descriptor),
                usbpcap_packet(packet_id=8, endpoint=0x83, transfer_number=0xFE, info=1, stage=0, status=-1073740544),
            ]
        )
        linktype, packets = verimark_pcap.parse_pcapng(BytesIO(raw))
        records, identities = verimark_pcap.correlate(packets)
        self.assertEqual(linktype, 249)
        self.assertEqual(records[1]["control_setup"]["bRequest"], "0x06")
        self.assertEqual(identities[(1, 23)], {"vid": 0x047D, "pid": 0x00F2})
        self.assertEqual(records[2]["transfer_type"], "unknown:254")
        self.assertEqual(records[2]["status_name"], "NTSTATUS_0xc0000500")
        self.assertEqual(records[2]["status_domain"], "ntstatus")

    def test_supplied_capture_is_identified_as_failed_hid_experiment(self) -> None:
        path = ROOT / "captures" / "verimark-047d-00f2.pcap.gz"
        if not path.exists():
            self.skipTest("private issue capture is intentionally not distributed")
        _linktype, packets = verimark_pcap.load_pcap(path)
        records, _identities = verimark_pcap.correlate(packets)
        selected = verimark_pcap.filter_records(records, identity=(0x047D, 0x00F2))
        result = verimark_pcap.summary(selected, 220, (0x047D, 0x00F2))
        self.assertEqual(result["verdict"], "interface-0 HID traffic; no biometric exchange")
        self.assertEqual(result["vendor_control_count"], 0)
        self.assertNotIn("0x83", result["endpoint_counts"])

    def test_session_report_decodes_padding_and_tls_without_payload_output(self) -> None:
        tls_record = bytes([23, 3, 3, 0, 25]) + bytes(range(25))
        wire_data = tls_record + b"\0\0"
        frame = verimark_session_report.classify_out_frame(6, wire_data)
        self.assertEqual(frame["frame_kind"], "tls-record-stream")
        self.assertEqual(frame["logical_length"], 30)
        self.assertEqual(frame["padding_length"], 2)
        self.assertEqual(frame["tls_records"][0]["content_type"], "application-data")
        self.assertNotIn("payload", json_keys(frame))

        handshake_record = bytes([22, 3, 3, 0, 4, 14, 0, 0, 0])
        wrapped = b"\x44\0\0\0" + handshake_record + b"\0\0\0"
        frame = verimark_session_report.classify_out_frame(5, wrapped)
        self.assertEqual(frame["frame_kind"], "tudor-tls-data")
        self.assertEqual(frame["wire_length"], 16)
        self.assertEqual(
            frame["tls_records"][0]["handshake_messages"][0]["message_type"],
            "server-hello-done",
        )

    def test_session_report_rejects_nonzero_padding(self) -> None:
        with self.assertRaises(verimark_session_report.SessionReportError):
            verimark_session_report.logical_out_payload(1, b"\x01" + b"\0" * 6 + b"\x01")


def json_keys(value: object) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key))
            keys.update(json_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(json_keys(item))
    return keys


if __name__ == "__main__":
    unittest.main()
