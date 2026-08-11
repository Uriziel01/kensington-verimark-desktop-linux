#!/usr/bin/env python3
"""Produce a redacted, deterministic catalog from Windows USBPcap traces.

This command is offline and emits lengths, setup fields, status values, and
payload hashes only. It never opens a USB device and never prints payload
bytes. The input path is reduced to its basename in the report so a local
private directory is not accidentally disclosed.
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
    filter_records,
    load_pcap,
    parse_hex_pair,
    correlate,
)


def _status(packet: UsbMonPacket) -> dict[str, object]:
    status = packet.status
    if packet.status_domain == "ntstatus":
        name = "success" if status == 0 else f"NTSTATUS_0x{status & 0xffffffff:08x}"
    else:
        name = {0: "success", -110: "ETIMEDOUT", -104: "ECONNRESET"}.get(status, "unknown")
    return {
        "status": status,
        "status_hex": f"0x{status & 0xffffffff:08x}",
        "status_name": name,
    }


def _setup_key(setup: ControlSetup) -> tuple[object, ...]:
    return (
        setup.bm_request_type,
        setup.b_request,
        setup.w_value,
        setup.w_index,
        setup.w_length,
    )


def _transaction(submit: UsbMonPacket, complete: UsbMonPacket, setup: ControlSetup) -> dict[str, object]:
    result: dict[str, object] = {
        "complete_index": complete.index,
        "timestamp": complete.timestamp,
        "endpoint": f"0x{complete.endpoint:02x}",
        "direction": setup.direction,
        "setup": setup.as_dict(),
        "request_payload_length": len(submit.captured_payload),
        "response_payload_length": len(complete.captured_payload),
        "response_payload_sha256": hashlib.sha256(complete.captured_payload).hexdigest(),
    }
    result.update(_status(complete))
    return result


def _paired_transactions(packets: Iterable[UsbMonPacket], selected: set[int]) -> list[dict[str, object]]:
    pending: dict[int, UsbMonPacket] = {}
    transactions: list[dict[str, object]] = []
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
        if submit is None or setup is None:
            continue
        transactions.append(_transaction(submit, packet, setup))
    return transactions


def _capture_report(path: Path, identity: tuple[int, int]) -> dict[str, object]:
    linktype, packets = load_pcap(path)
    records, _identities = correlate(packets)
    selected_records = filter_records(records, identity=identity)
    selected = {int(record["index"]) for record in selected_records}

    endpoint_counts = Counter(record["endpoint"] for record in selected_records)
    transfer_counts = Counter(record["transfer_type"] for record in selected_records)
    control_records = [record for record in selected_records if record.get("control_setup")]
    vendor_records = [
        record for record in control_records if record["control_setup"]["kind"] == "vendor"
    ]
    vendor_transactions = [
        transaction
        for transaction in _paired_transactions(packets, selected)
        if transaction["setup"]["kind"] == "vendor"
    ]
    setup_counts = Counter(
        json.dumps(record["control_setup"], sort_keys=True) for record in vendor_records
    )
    event_records = [
        record
        for record in selected_records
        if record["endpoint"] == "0x83" and record["event"] in {"complete", "error"}
    ]
    unknown_records = [
        record
        for record in selected_records
        if record["transfer_type"].startswith("unknown:")
    ]
    report: dict[str, object] = {
        "capture": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "pcap_linktype": linktype,
        "usb_identity": {"vid": identity[0], "pid": identity[1]},
        "raw_packet_count": len(packets),
        "selected_record_count": len(selected_records),
        "time_range": [selected_records[0]["timestamp"], selected_records[-1]["timestamp"]]
        if selected_records
        else [],
        "endpoint_counts": dict(sorted(endpoint_counts.items())),
        "transfer_counts": dict(sorted(transfer_counts.items())),
        "control_record_count": len(control_records),
        "vendor_record_count": len(vendor_records),
        "vendor_setup_counts": [
            {"setup": json.loads(key), "count": count}
            for key, count in sorted(setup_counts.items())
        ],
        "vendor_transactions": vendor_transactions,
        "endpoint_83_completions": [
            {
                "index": record["index"],
                "timestamp": record["timestamp"],
                "length": record["captured_length"],
                "payload_sha256": record["payload_sha256"],
                "status": record["status"],
                "status_hex": record["status_hex"],
                "status_name": record["status_name"],
            }
            for record in event_records
        ],
        "unknown_transfer_records": [
            {
                "index": record["index"],
                "timestamp": record["timestamp"],
                "endpoint": record["endpoint"],
                "transfer_type": record["transfer_type"],
                "event": record["event"],
                "length": record["length"],
                "captured_length": record["captured_length"],
                "status_hex": record["status_hex"],
                "status_name": record["status_name"],
            }
            for record in unknown_records
        ],
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcaps", nargs="+", type=Path)
    parser.add_argument("--usb-id", required=True, type=lambda value: parse_hex_pair(value, ":"))
    args = parser.parse_args()
    reports = [_capture_report(path, args.usb_id) for path in args.pcaps]
    print(json.dumps(reports, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
