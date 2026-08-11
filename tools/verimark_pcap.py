#!/usr/bin/env python3
"""Decode usbmon and USBPcap captures without exposing payloads by default.

The supported link types are DLT_USB_LINUX_MMAPPED (220), used by the supplied
Linux issue capture, and LINKTYPE_USBPCAP (249), used by USBPcap pcapng files.
The decoder is strictly offline: it opens a file, parses bytes, and never opens
a USB device.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import BinaryIO, Iterable


DLT_USB_LINUX_MMAPPED = 220
DLT_USBPCAP = 249
USBMON_HEADER_SIZE = 64
XFER_TYPES = {0: "isochronous", 1: "interrupt", 2: "control", 3: "bulk"}
EVENT_TYPES = {b"S": "submit", b"C": "complete", b"E": "error"}
STATUS_NAMES = {
    0: "success",
    -2: "ENOENT",
    -4: "EINTR",
    -19: "ENODEV",
    -32: "EPIPE",
    -104: "ECONNRESET",
    -110: "ETIMEDOUT",
    -115: "EINPROGRESS",
}


class PcapError(ValueError):
    pass


@dataclass(frozen=True)
class ControlSetup:
    bm_request_type: int
    b_request: int
    w_value: int
    w_index: int
    w_length: int

    @property
    def direction(self) -> str:
        return "in" if self.bm_request_type & 0x80 else "out"

    @property
    def request_kind(self) -> str:
        return {0: "standard", 1: "class", 2: "vendor"}.get(
            (self.bm_request_type >> 5) & 0x03, "reserved"
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "bmRequestType": f"0x{self.bm_request_type:02x}",
            "bRequest": f"0x{self.b_request:02x}",
            "wValue": f"0x{self.w_value:04x}",
            "wIndex": f"0x{self.w_index:04x}",
            "wLength": self.w_length,
            "direction": self.direction,
            "kind": self.request_kind,
        }


@dataclass(frozen=True)
class UsbMonPacket:
    index: int
    timestamp_seconds: int
    timestamp_microseconds: int
    capture_length: int
    original_length: int
    packet_id: int
    event: str
    transfer_type: str
    endpoint: int
    device_address: int
    bus: int
    setup_flag: int
    data_flag: int
    status: int
    length: int
    captured_payload: bytes
    setup: ControlSetup | None
    status_domain: str = "errno"
    usbpcap_function: int | None = None
    usbpcap_info: int | None = None
    usbpcap_stage: int | None = None
    usbpcap_transfer_number: int | None = None

    @property
    def direction(self) -> str:
        return "in" if self.endpoint & 0x80 else "out"

    @property
    def device_key(self) -> tuple[int, int]:
        return self.bus, self.device_address

    @property
    def timestamp(self) -> str:
        return f"{self.timestamp_seconds}.{self.timestamp_microseconds:06d}"

    def record(self, payload: bool = False, identity: dict[str, int] | None = None) -> dict[str, object]:
        if self.status_domain == "ntstatus":
            status_name = "success" if self.status == 0 else f"NTSTATUS_0x{self.status & 0xffffffff:08x}"
        else:
            status_name = STATUS_NAMES.get(self.status, "unknown")
        result: dict[str, object] = {
            "index": self.index,
            "timestamp": self.timestamp,
            "bus": self.bus,
            "device_address": self.device_address,
            "endpoint": f"0x{self.endpoint:02x}",
            "direction": self.direction,
            "event": self.event,
            "transfer_type": self.transfer_type,
            "status": self.status,
            "status_hex": f"0x{self.status & 0xffffffff:08x}",
            "status_name": status_name,
            "length": self.length,
            "captured_length": len(self.captured_payload),
            "payload_sha256": hashlib.sha256(self.captured_payload).hexdigest(),
        }
        if identity:
            result["usb_identity"] = identity
        if self.setup:
            result["control_setup"] = self.setup.as_dict()
        if self.status_domain != "errno":
            result["status_domain"] = self.status_domain
        if self.usbpcap_function is not None:
            result["usbpcap_function"] = f"0x{self.usbpcap_function:04x}"
            result["usbpcap_info"] = self.usbpcap_info
            result["usbpcap_stage"] = self.usbpcap_stage
            result["usbpcap_transfer_number"] = self.usbpcap_transfer_number
        if payload:
            result["payload_hex"] = self.captured_payload.hex()
        return result


def _pcap_endian(magic: bytes) -> tuple[str, bool]:
    if magic == b"\xd4\xc3\xb2\xa1":
        return "<", False
    if magic == b"\xa1\xb2\xc3\xd4":
        return ">", False
    if magic == b"\x4d\x3c\xb2\xa1":
        return "<", True
    if magic == b"\xa1\xb2\x3c\x4d":
        return ">", True
    raise PcapError(f"unsupported PCAP magic {magic.hex()}")


def _control_setup(raw: bytes, endian: str) -> ControlSetup | None:
    if len(raw) < USBMON_HEADER_SIZE or raw[9] != 2:
        return None
    values = struct.unpack_from(endian + "BBHHH", raw, 40)
    return ControlSetup(*values)


def parse_pcap(stream: BinaryIO) -> tuple[int, list[UsbMonPacket]]:
    global_header = stream.read(24)
    if len(global_header) != 24:
        raise PcapError("truncated PCAP global header")
    endian, nanoseconds = _pcap_endian(global_header[:4])
    version_major, version_minor, _zone, _sigfigs, snaplen, linktype = struct.unpack_from(
        endian + "HHIIII", global_header, 4
    )
    if (version_major, version_minor) != (2, 4):
        raise PcapError(f"unsupported PCAP version {version_major}.{version_minor}")
    if linktype != DLT_USB_LINUX_MMAPPED:
        raise PcapError(f"expected USB_LINUX_MMAPPED link type 220, got {linktype}")

    packets: list[UsbMonPacket] = []
    packet_header = struct.Struct(endian + "IIII")
    while True:
        raw_header = stream.read(packet_header.size)
        if not raw_header:
            break
        if len(raw_header) != packet_header.size:
            raise PcapError("truncated PCAP packet header")
        ts_seconds, ts_fraction, captured_length, original_length = packet_header.unpack(raw_header)
        raw = stream.read(captured_length)
        if len(raw) != captured_length:
            raise PcapError("truncated PCAP packet data")
        if len(raw) < USBMON_HEADER_SIZE:
            raise PcapError(f"packet {len(packets)} is shorter than a usbmon header")

        packet_id = struct.unpack_from(endian + "Q", raw, 0)[0]
        event = EVENT_TYPES.get(raw[8:9], f"0x{raw[8]:02x}")
        transfer_type = XFER_TYPES.get(raw[9], f"unknown:{raw[9]}")
        endpoint = raw[10]
        device_address = raw[11]
        bus = struct.unpack_from(endian + "H", raw, 12)[0]
        setup_flag = raw[14]
        data_flag = raw[15]
        # usbmon's padded header stores timeval seconds in the first word and
        # microseconds at offset 24; the other word in the timeval is padding
        # on this link type. Status/length/len_cap follow at 28/32/36.
        usb_ts_seconds = struct.unpack_from(endian + "I", raw, 16)[0]
        usb_ts_microseconds = struct.unpack_from(endian + "I", raw, 24)[0]
        status = struct.unpack_from(endian + "i", raw, 28)[0]
        length = struct.unpack_from(endian + "I", raw, 32)[0]
        len_cap = struct.unpack_from(endian + "I", raw, 36)[0]
        payload_end = min(len(raw), USBMON_HEADER_SIZE + len_cap)
        payload = raw[USBMON_HEADER_SIZE:payload_end]
        packets.append(
            UsbMonPacket(
                index=len(packets),
                timestamp_seconds=usb_ts_seconds or ts_seconds,
                timestamp_microseconds=usb_ts_microseconds if usb_ts_microseconds < 1_000_000 else ts_fraction,
                capture_length=captured_length,
                original_length=original_length,
                packet_id=packet_id,
                event=event,
                transfer_type=transfer_type,
                endpoint=endpoint,
                device_address=device_address,
                bus=bus,
                setup_flag=setup_flag,
                data_flag=data_flag,
                status=status,
                length=length,
                captured_payload=payload,
                setup=_control_setup(raw, endian),
            )
        )
    return linktype, packets


def _pcapng_options(data: bytes, endian: str) -> dict[int, bytes]:
    options: dict[int, bytes] = {}
    offset = 0
    while offset + 4 <= len(data):
        code, length = struct.unpack_from(endian + "HH", data, offset)
        offset += 4
        if code == 0:
            break
        value = data[offset : offset + length]
        options[code] = value
        offset += (length + 3) & ~3
    return options


def _pcapng_endian(first_block: bytes) -> str:
    if len(first_block) < 12:
        raise PcapError("truncated pcapng section header")
    if first_block[8:12] == b"M<+\x1a":
        return "<"
    if first_block[8:12] == b"\x1a+<M":
        return ">"
    raise PcapError("invalid pcapng section byte-order magic")


def _usbpcap_packet(raw: bytes, index: int, seconds: int, microseconds: int) -> UsbMonPacket:
    """Decode LINKTYPE_USBPCAP (249).

    USBPcap's packed base header is 27 bytes. Control transfers append a
    one-byte stage field, making their header length 28 bytes. The payload
    begins at the advertised header length and has the advertised data length.
    """
    if len(raw) < 27:
        raise PcapError(f"USBPcap packet {index} is shorter than its base header")
    header_length = struct.unpack_from("<H", raw, 0)[0]
    if header_length < 27 or header_length > len(raw):
        raise PcapError(f"USBPcap packet {index} has invalid header length {header_length}")
    packet_id = struct.unpack_from("<Q", raw, 2)[0]
    # USBPcap stores an NTSTATUS value, unlike usbmon's signed errno field.
    status = struct.unpack_from("<i", raw, 10)[0]
    function = struct.unpack_from("<H", raw, 14)[0]
    info = raw[16]
    bus = struct.unpack_from("<H", raw, 17)[0]
    device_address = struct.unpack_from("<H", raw, 19)[0]
    endpoint = raw[21]
    transfer_number = raw[22]
    length = struct.unpack_from("<I", raw, 23)[0]
    transfer_type = XFER_TYPES.get(transfer_number, f"unknown:{transfer_number}")
    stage = raw[27] if transfer_number == 2 and header_length >= 28 else None
    payload_end = min(len(raw), header_length + length)
    payload = raw[header_length:payload_end]
    event = "complete" if info & 0x01 else "submit"
    # Keep the stage/function available in the record without treating either
    # as a payload. The control setup itself is correlated below.
    setup = None
    if transfer_number == 2 and stage == 0 and len(payload) >= 8:
        setup = ControlSetup(*struct.unpack_from("<BBHHH", payload, 0))
        payload = payload[8:]
    packet = UsbMonPacket(
        index=index,
        timestamp_seconds=seconds,
        timestamp_microseconds=microseconds,
        capture_length=len(raw),
        original_length=len(raw),
        packet_id=packet_id,
        event=event,
        transfer_type=transfer_type,
        endpoint=endpoint,
        device_address=device_address,
        bus=bus,
        setup_flag=stage if stage is not None else function,
        data_flag=info,
        status=status,
        length=len(payload),
        captured_payload=payload,
        setup=setup,
        status_domain="ntstatus",
        usbpcap_function=function,
        usbpcap_info=info,
        usbpcap_stage=stage,
        usbpcap_transfer_number=transfer_number,
    )
    return packet


def parse_pcapng(stream: BinaryIO) -> tuple[int, list[UsbMonPacket]]:
    """Parse pcapng Section Header, Interface Description, and EPB blocks."""
    first = stream.read(12)
    if len(first) != 12 or first[:4] != b"\x0a\x0d\x0d\x0a":
        raise PcapError("truncated pcapng section header")
    endian = _pcapng_endian(first)
    block_length = struct.unpack_from(endian + "I", first, 4)[0]
    remaining = stream.read(block_length - 12)
    if len(remaining) != block_length - 12:
        raise PcapError("truncated pcapng section header block")
    section = first + remaining
    if struct.unpack_from(endian + "I", section, 4)[0] != block_length:
        raise PcapError("invalid pcapng section header length")

    interfaces: dict[int, tuple[int, float]] = {}
    packets: list[UsbMonPacket] = []
    interface_linktypes: set[int] = set()
    while True:
        header = stream.read(8)
        if not header:
            break
        if len(header) != 8:
            raise PcapError("truncated pcapng block header")
        block_type, block_length = struct.unpack(endian + "II", header)
        if block_length < 12 or block_length % 4:
            raise PcapError(f"invalid pcapng block length {block_length}")
        body_and_trailer = stream.read(block_length - 8)
        if len(body_and_trailer) != block_length - 8:
            raise PcapError("truncated pcapng block")
        body = body_and_trailer[:-4]
        trailer_length = struct.unpack_from(endian + "I", body_and_trailer, len(body))[0]
        if trailer_length != block_length:
            raise PcapError("pcapng block length trailer mismatch")

        if block_type == 1:  # Interface Description Block
            if len(body) < 8:
                raise PcapError("truncated pcapng interface description")
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            snaplen = struct.unpack_from(endian + "I", body, 4)[0]
            options = _pcapng_options(body[8:], endian)
            # if_tsresol is 10^-decimal for a value without bit 7; a value
            # with bit 7 set means 2^-value. USBPcap records use 10^-6.
            resolution_value = options.get(9, b"\x06")[0]
            resolution = 2.0 ** -resolution_value if resolution_value & 0x80 else 10.0 ** -resolution_value
            interface_id = len(interfaces)
            interfaces[interface_id] = (linktype, resolution)
            interface_linktypes.add(linktype)
        elif block_type == 6:  # Enhanced Packet Block
            if len(body) < 20:
                raise PcapError("truncated pcapng enhanced packet block")
            interface_id, timestamp_high, timestamp_low, captured_length, original_length = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if interface_id not in interfaces:
                raise PcapError(f"pcapng packet references unknown interface {interface_id}")
            linktype, resolution = interfaces[interface_id]
            packet_data = body[20 : 20 + captured_length]
            if len(packet_data) != captured_length:
                raise PcapError("truncated pcapng enhanced packet payload")
            timestamp_units = (timestamp_high << 32) | timestamp_low
            timestamp_seconds = int(timestamp_units * resolution)
            timestamp_microseconds = int((timestamp_units * resolution - timestamp_seconds) * 1_000_000)
            if linktype != DLT_USBPCAP:
                raise PcapError(f"expected USBPcap link type 249, got {linktype}")
            packet = _usbpcap_packet(packet_data, len(packets), timestamp_seconds, timestamp_microseconds)
            # Preserve the original captured/original lengths from EPB rather
            # than the USBPcap payload length.
            packet = UsbMonPacket(
                **{
                    **packet.__dict__,
                    "capture_length": captured_length,
                    "original_length": original_length,
                }
            )
            packets.append(packet)
    if not interface_linktypes:
        raise PcapError("pcapng contains no interface description")
    if len(interface_linktypes) != 1:
        raise PcapError(f"pcapng contains multiple link types: {sorted(interface_linktypes)}")
    return next(iter(interface_linktypes)), packets


def load_pcap(path: Path) -> tuple[int, list[UsbMonPacket]]:
    opener = gzip.open if path.name.endswith(".gz") else open
    with opener(path, "rb") as stream:
        prefix = stream.peek(4)[:4] if hasattr(stream, "peek") else stream.read(4)
        if not hasattr(stream, "peek"):
            stream.seek(0)
        if prefix == b"\x0a\x0d\x0d\x0a":
            return parse_pcapng(stream)
        return parse_pcap(stream)


def _descriptor_identity(payload: bytes) -> dict[str, int] | None:
    if len(payload) < 12 or payload[1] != 1:
        return None
    return {"vid": int.from_bytes(payload[8:10], "little"), "pid": int.from_bytes(payload[10:12], "little")}


def correlate(
    packets: Iterable[UsbMonPacket], include_payload: bool = False
) -> tuple[list[dict[str, object]], dict[tuple[int, int], dict[str, int]]]:
    """Pair submit/complete records and learn USB identities from descriptors."""
    packet_list = list(packets)
    submits: dict[int, UsbMonPacket] = {}
    identities: dict[tuple[int, int], dict[str, int]] = {}
    correlated: list[dict[str, object]] = []
    for packet in packet_list:
        setup = packet.setup
        if packet.event == "submit":
            submits[packet.packet_id] = packet
        elif packet.event in {"complete", "error"}:
            submit = submits.pop(packet.packet_id, None)
            if submit is not None and submit.setup is not None:
                setup = submit.setup
            if packet.transfer_type == "control" and setup:
                descriptor = _descriptor_identity(packet.captured_payload)
                if setup.b_request == 6 and (setup.w_value >> 8) == 1 and descriptor:
                    identities[packet.device_key] = descriptor
                if setup.b_request == 5 and packet.status == 0:
                    old_identity = identities.pop(packet.device_key, None)
                    if old_identity:
                        identities[(packet.bus, setup.w_value & 0x7f)] = old_identity
        identity = identities.get(packet.device_key)
        record = packet.record(payload=include_payload, identity=identity)
        # The padded usbmon header in a completion contains an empty setup
        # union. The submit carries the actual control setup, so always use the
        # correlated value for the completion record.
        if setup:
            record["control_setup"] = setup.as_dict()
        correlated.append(record)
    return correlated, identities


def filter_records(
    records: list[dict[str, object]],
    device: tuple[int, int] | None = None,
    identity: tuple[int, int] | None = None,
) -> list[dict[str, object]]:
    filtered = records
    if device:
        filtered = [r for r in filtered if (r["bus"], r["device_address"]) == device]
    if identity:
        filtered = [
            r
            for r in filtered
            if r.get("usb_identity", {}).get("vid") == identity[0]
            and r.get("usb_identity", {}).get("pid") == identity[1]
        ]
    return filtered


def summary(records: list[dict[str, object]], linktype: int, requested_identity: tuple[int, int] | None) -> dict[str, object]:
    endpoint_counts: dict[str, int] = {}
    transfer_counts: dict[str, int] = {}
    controls: list[dict[str, object]] = []
    for record in records:
        endpoint_counts[record["endpoint"]] = endpoint_counts.get(record["endpoint"], 0) + 1
        transfer_counts[record["transfer_type"]] = transfer_counts.get(record["transfer_type"], 0) + 1
        setup = record.get("control_setup")
        if setup:
            controls.append(
                {
                    "index": record["index"],
                    "event": record["event"],
                    "endpoint": record["endpoint"],
                    "setup": setup,
                }
            )
    endpoints = set(endpoint_counts)
    vendor_controls = [c for c in controls if c["setup"]["kind"] == "vendor"]
    verdict = "insufficient evidence"
    if "0x83" not in endpoints and ("0x01" in endpoints or "0x81" in endpoints) and not vendor_controls:
        verdict = "interface-0 HID traffic; no biometric exchange"
    elif "0x83" in endpoints or vendor_controls:
        verdict = "biometric-path candidate traffic present; correlate with a working Windows trace"
    result = {
        "pcap_linktype": linktype,
        "packet_count": len(records),
        "endpoint_counts": dict(sorted(endpoint_counts.items())),
        "transfer_counts": dict(sorted(transfer_counts.items())),
        "vendor_control_count": len(vendor_controls),
        "control_count": len(controls),
        "verdict": verdict,
    }
    if requested_identity:
        result["requested_usb_identity"] = {"vid": requested_identity[0], "pid": requested_identity[1]}
    return result


def parse_hex_pair(value: str, separator: str = ":") -> tuple[int, int]:
    try:
        left, right = value.lower().split(separator, 1)
        return int(left, 16), int(right, 16)
    except (ValueError, TypeError):
        raise argparse.ArgumentTypeError(f"expected HEX{separator}HEX, got {value!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--device", type=lambda value: parse_hex_pair(value, ":"), help="filter BUS:ADDRESS")
    parser.add_argument("--usb-id", type=lambda value: parse_hex_pair(value, ":"), help="filter VID:PID")
    parser.add_argument("--records", action="store_true", help="emit one redacted JSON record per packet")
    parser.add_argument("--payload", action="store_true", help="include payload bytes; never use for committed reports")
    args = parser.parse_args()
    linktype, packets = load_pcap(args.pcap)
    records, _identities = correlate(packets, include_payload=args.payload)
    selected = filter_records(records, device=args.device, identity=args.usb_id)
    if args.records:
        for record in selected:
            print(json.dumps(record, sort_keys=True))
        return 0
    print(json.dumps(summary(selected, linktype, args.usb_id), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
