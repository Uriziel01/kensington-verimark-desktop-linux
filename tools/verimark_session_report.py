#!/usr/bin/env python3
"""Classify Kensington command and TLS framing without exposing payload bytes.

This tool is offline-only. It emits command IDs, TLS record metadata, lengths,
and framing invariants. It never emits request/response bodies or key material.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from typing import Iterable


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from verimark_pcap import (  # noqa: E402
    ControlSetup,
    UsbMonPacket,
    correlate,
    filter_records,
    load_pcap,
    parse_hex_pair,
)


COMMAND_NAMES = {
    0x01: "GET_VERSION",
    0x19: "GET_START_INFO",
    0x44: "TLS_DATA",
    0x8E: "READ_IOTA",
}
TLS_CONTENT_TYPES = {
    20: "change-cipher-spec",
    21: "alert",
    22: "handshake",
    23: "application-data",
}
TLS_HANDSHAKE_TYPES = {
    1: "client-hello",
    2: "server-hello",
    11: "certificate",
    13: "certificate-request",
    14: "server-hello-done",
    15: "certificate-verify",
    16: "client-key-exchange",
    20: "finished",
}


class SessionReportError(ValueError):
    """Raised when capture framing violates a required invariant."""


def logical_out_payload(w_value: int, wire_data: bytes) -> tuple[bytes, int]:
    """Remove capture-confirmed eight-byte padding from a 0x16 OUT body."""
    if not wire_data or len(wire_data) % 8:
        raise SessionReportError("0x16 wire length is not a positive multiple of eight")
    if not 0 <= w_value <= 7:
        raise SessionReportError("0x16 wValue is outside the observed remainder range")

    logical_length = len(wire_data) if w_value == 0 else len(wire_data) - 8 + w_value
    if logical_length <= 0 or any(wire_data[logical_length:]):
        raise SessionReportError("0x16 padding is not all zero")
    if logical_length % 8 != w_value:
        raise SessionReportError("0x16 wValue does not encode logical length modulo eight")
    return wire_data[:logical_length], len(wire_data) - logical_length


def tls_record_metadata(data: bytes) -> list[dict[str, object]]:
    """Return metadata for a complete TLS 1.2 record stream."""
    if not data:
        raise SessionReportError("empty TLS record stream")
    records: list[dict[str, object]] = []
    offset = 0
    encrypted = False
    while offset < len(data):
        if len(data) - offset < 5:
            raise SessionReportError("truncated TLS record header")
        content_type = data[offset]
        if content_type not in TLS_CONTENT_TYPES or data[offset + 1 : offset + 3] != b"\x03\x03":
            raise SessionReportError("not a supported TLS 1.2 record")
        fragment_length = int.from_bytes(data[offset + 3 : offset + 5], "big")
        record_length = fragment_length + 5
        if record_length > len(data) - offset:
            raise SessionReportError("truncated TLS record body")
        record: dict[str, object] = {
            "offset": offset,
            "content_type": TLS_CONTENT_TYPES[content_type],
            "version": "3.3",
            "fragment_length": fragment_length,
            "record_length": record_length,
        }
        fragment = data[offset + 5 : offset + record_length]
        if content_type == 22 and not encrypted:
            try:
                record["handshake_messages"] = handshake_message_metadata(fragment)
            except SessionReportError:
                record["handshake_messages"] = "opaque-or-encrypted"
        records.append(record)
        if content_type == 20:
            encrypted = True
        offset += record_length
    return records


def handshake_message_metadata(fragment: bytes) -> list[dict[str, object]]:
    messages: list[dict[str, object]] = []
    offset = 0
    while offset < len(fragment):
        if len(fragment) - offset < 4:
            raise SessionReportError("truncated TLS handshake header")
        message_type = fragment[offset]
        message_length = int.from_bytes(fragment[offset + 1 : offset + 4], "big")
        total_length = message_length + 4
        if total_length > len(fragment) - offset:
            raise SessionReportError("truncated TLS handshake message")
        body = fragment[offset + 4 : offset + total_length]
        message: dict[str, object] = {
            "offset": offset,
            "message_type": TLS_HANDSHAKE_TYPES.get(message_type, f"unknown-0x{message_type:02x}"),
            "message_length": message_length,
        }
        if message_type in {1, 2}:
            message.update(hello_metadata(message_type, body))
        messages.append(message)
        offset += total_length
    return messages


def hello_metadata(message_type: int, body: bytes) -> dict[str, object]:
    if len(body) < 35:
        raise SessionReportError("truncated TLS hello")
    session_id_length = body[34]
    position = 35 + session_id_length
    if position > len(body):
        raise SessionReportError("truncated TLS hello session ID")
    result: dict[str, object] = {
        "inner_version": f"0x{int.from_bytes(body[:2], 'big'):04x}",
        "session_id_length": session_id_length,
    }
    if message_type == 1:
        if position + 2 > len(body):
            raise SessionReportError("truncated ClientHello cipher-suite length")
        suites_length = int.from_bytes(body[position : position + 2], "big")
        position += 2
        if suites_length % 2 or position + suites_length > len(body):
            raise SessionReportError("invalid ClientHello cipher-suite vector")
        result["offered_cipher_suites"] = [
            f"0x{int.from_bytes(body[index:index + 2], 'big'):04x}"
            for index in range(position, position + suites_length, 2)
        ]
    else:
        if position + 3 > len(body):
            raise SessionReportError("truncated ServerHello selection")
        result["selected_cipher_suite"] = f"0x{int.from_bytes(body[position:position + 2], 'big'):04x}"
        result["compression_method"] = body[position + 2]
    return result


def classify_out_frame(w_value: int, wire_data: bytes) -> dict[str, object]:
    logical, padding_length = logical_out_payload(w_value, wire_data)
    result: dict[str, object] = {
        "wire_length": len(wire_data),
        "logical_length": len(logical),
        "padding_length": padding_length,
    }

    if logical.startswith(b"\x44\x00\x00\x00"):
        result["frame_kind"] = "tudor-tls-data"
        result["tls_records"] = tls_record_metadata(logical[4:])
        return result
    try:
        records = tls_record_metadata(logical)
    except SessionReportError:
        result["frame_kind"] = "plain-command"
        result["command_id"] = f"0x{logical[0]:02x}"
        result["command_name"] = COMMAND_NAMES.get(logical[0], "unknown")
        return result

    result["frame_kind"] = "tls-record-stream"
    result["tls_records"] = records
    return result


def classify_in_frame(data: bytes) -> dict[str, object]:
    result: dict[str, object] = {"actual_length": len(data)}
    try:
        result["tls_records"] = tls_record_metadata(data)
        result["frame_kind"] = "tls-record-stream"
    except SessionReportError:
        result["frame_kind"] = "plain-response"
        result["status"] = f"0x{int.from_bytes(data[:2], 'little'):04x}" if len(data) >= 2 else "truncated"
    return result


def paired_vendor_transactions(
    packets: Iterable[UsbMonPacket], selected: set[int]
) -> Iterable[tuple[UsbMonPacket, UsbMonPacket, ControlSetup]]:
    pending: dict[int, UsbMonPacket] = {}
    for packet in packets:
        if packet.index not in selected:
            continue
        if packet.event == "submit":
            pending[packet.packet_id] = packet
            continue
        if packet.event not in {"complete", "error"}:
            continue
        submit = pending.pop(packet.packet_id, None)
        setup = (submit.setup if submit else None) or packet.setup
        if submit and setup and setup.request_kind == "vendor":
            yield submit, packet, setup


def capture_session_report(path: Path, identity: tuple[int, int]) -> dict[str, object]:
    _linktype, packets = load_pcap(path)
    records, _identities = correlate(packets)
    selected_records = filter_records(records, identity=identity)
    selected = {int(record["index"]) for record in selected_records}
    out_frames: list[dict[str, object]] = []
    in_frames: list[dict[str, object]] = []

    for submit, complete, setup in paired_vendor_transactions(packets, selected):
        if setup.bm_request_type == 0x40 and setup.b_request == 0x16:
            frame = classify_out_frame(setup.w_value, submit.captured_payload)
            frame.update(
                {
                    "complete_index": complete.index,
                    "wValue": setup.w_value,
                    "wLength": setup.w_length,
                }
            )
            out_frames.append(frame)
        elif setup.bm_request_type == 0xC0 and setup.b_request == 0x17:
            frame = classify_in_frame(complete.captured_payload)
            frame.update(
                {
                    "complete_index": complete.index,
                    "wValue": setup.w_value,
                    "wLength": setup.w_length,
                }
            )
            in_frames.append(frame)

    frame_kinds = Counter(str(frame["frame_kind"]) for frame in out_frames)
    tls_types = Counter(
        str(record["content_type"])
        for frame in out_frames + in_frames
        for record in frame.get("tls_records", [])
    )
    return {
        "capture": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "usb_identity": {"vid": identity[0], "pid": identity[1]},
        "command_out_count": len(out_frames),
        "response_in_count": len(in_frames),
        "out_frame_kinds": dict(sorted(frame_kinds.items())),
        "tls_record_types": dict(sorted(tls_types.items())),
        "out_framing_checks": {
            "all_wire_lengths_multiple_of_8": all(frame["wire_length"] % 8 == 0 for frame in out_frames),
            "all_padding_zero": True,
            "all_wValue_matches_logical_length_modulo_8": all(
                frame["wValue"] == frame["logical_length"] % 8 for frame in out_frames
            ),
        },
        "out_frames": out_frames,
        "in_frames": in_frames,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcaps", nargs="+", type=Path)
    parser.add_argument("--usb-id", required=True, type=lambda value: parse_hex_pair(value, ":"))
    args = parser.parse_args()
    reports = [capture_session_report(path, args.usb_id) for path in args.pcaps]
    print(json.dumps(reports, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
