#!/usr/bin/env python3
"""Execute the single approved VeriMark read-only status query.

The request is hard-coded to bmRequestType=0xc0, bRequest=0x14, wValue=0,
wIndex=0, wLength=2. There is no generic request interface and no retry loop.
Payload bytes are never printed.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path

from verimark_probe import (
    BIOMETRIC_INTERFACE,
    HID_INTERFACE,
    Libusb,
    PID,
    VID,
    discover,
    topology_checks,
)


APPROVAL_TOKEN = "READ_ONLY_C0_14_ONCE"
REQUEST = {
    "bmRequestType": "0xc0",
    "bRequest": "0x14",
    "wValue": "0x0000",
    "wIndex": "0x0000",
    "wLength": 2,
    "timeout_ms": 2000,
}


def capture_is_active(path: Path) -> bool:
    expected = str(path)
    for command_line in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            arguments = command_line.read_bytes().split(b"\0")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        decoded = [argument.decode("utf-8", "replace") for argument in arguments if argument]
        if decoded and Path(decoded[0]).name == "tcpdump" and expected in decoded:
            return True
    return False


def execute_once(capture_file: Path) -> tuple[dict[str, object], bool]:
    report: dict[str, object] = {
        "schema": 1,
        "usb_id": f"{VID:04x}:{PID:04x}",
        "physical_interface": BIOMETRIC_INTERFACE,
        "capture_file": capture_file.name,
        "capture_active_before_request": capture_is_active(capture_file),
        "request": REQUEST,
        "transfer_attempts": 0,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
        "payload_logged": False,
    }
    if not report["capture_active_before_request"]:
        report["error"] = "the requested tcpdump capture is not active"
        return report, False

    devices = discover()
    if len(devices) != 1:
        report["error"] = f"expected exactly one reader, found {len(devices)}"
        return report, False
    checks = topology_checks(devices[0])
    report["topology_checks"] = checks
    if not all(checks.values()):
        report["error"] = "topology safety checks failed"
        return report, False

    usb = Libusb()
    usb.library.libusb_control_transfer.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint8,
        ctypes.c_uint8,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.c_uint16,
        ctypes.c_uint,
    ]
    usb.library.libusb_control_transfer.restype = ctypes.c_int

    context = ctypes.c_void_p()
    init_status = usb.library.libusb_init(ctypes.byref(context))
    if init_status != 0:
        report["error"] = usb.error_name(init_status)
        return report, False

    handle: int | None = None
    claimed = False
    release_status: int | None = None
    success = False
    try:
        handle = usb.library.libusb_open_device_with_vid_pid(context, VID, PID)
        if not handle:
            report["error"] = "device could not be opened"
            return report, False

        hid_before = usb.library.libusb_kernel_driver_active(handle, HID_INTERFACE)
        biometric_before = usb.library.libusb_kernel_driver_active(handle, BIOMETRIC_INTERFACE)
        report["hid_kernel_active_before"] = hid_before
        report["biometric_kernel_active_before"] = biometric_before
        if hid_before != 1 or biometric_before == 1:
            report["error"] = "unsafe kernel-driver state; request not sent"
            return report, False

        claim_status = usb.library.libusb_claim_interface(handle, BIOMETRIC_INTERFACE)
        report["claim_status"] = claim_status
        if claim_status != 0:
            report["error"] = usb.error_name(claim_status)
            return report, False
        claimed = True

        response = (ctypes.c_ubyte * 2)()
        report["transfer_attempts"] = 1
        transfer_status = usb.library.libusb_control_transfer(
            handle,
            0xC0,
            0x14,
            0,
            0,
            response,
            2,
            2000,
        )
        report["transfer_status"] = transfer_status
        if transfer_status < 0:
            report["error"] = usb.error_name(transfer_status)
            return report, False

        response_bytes = bytes(response[:transfer_status])
        report["response_length"] = transfer_status
        report["response_sha256"] = hashlib.sha256(response_bytes).hexdigest()
        if transfer_status != 2:
            report["error"] = "short response"
            return report, False
        success = True
    finally:
        if claimed and handle:
            release_status = usb.library.libusb_release_interface(handle, BIOMETRIC_INTERFACE)
            report["release_status"] = release_status
            if release_status != 0:
                report["release_error"] = usb.error_name(release_status)
                success = False
        if handle:
            report["hid_kernel_active_after"] = usb.library.libusb_kernel_driver_active(
                handle, HID_INTERFACE
            )
            usb.library.libusb_close(handle)
        usb.library.libusb_exit(context)

    report["success"] = success
    return report, success


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--approval-token")
    parser.add_argument("--capture-file", type=Path)
    args = parser.parse_args()

    if not args.execute:
        print(json.dumps({"dry_run": True, "request": REQUEST}, indent=2, sort_keys=True))
        return 0
    if args.approval_token != APPROVAL_TOKEN:
        parser.error(f"--approval-token must be {APPROVAL_TOKEN}")
    if args.capture_file is None:
        parser.error("--capture-file is required with --execute")

    report, success = execute_once(args.capture_file)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
