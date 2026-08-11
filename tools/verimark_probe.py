#!/usr/bin/env python3
"""Inspect VeriMark USB topology and optionally claim/release MI_01 safely.

The probe reads Linux sysfs descriptors. With --claim-release it opens the
device through libusb, verifies that MI_00 remains kernel-owned, claims and
releases only physical interface 1, and checks MI_00 again. It never resets,
reconfigures, detaches a kernel driver, or submits a USB transfer.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import json
from pathlib import Path
from typing import Any


DEFAULT_SYSFS = Path("/sys/bus/usb/devices")
VID = 0x047D
PID = 0x00F2
HID_INTERFACE = 0
BIOMETRIC_INTERFACE = 1


class ProbeError(RuntimeError):
    pass


def _read(path: Path, *, required: bool = True) -> str | None:
    try:
        return path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        if required:
            raise ProbeError(f"missing sysfs attribute: {path}")
        return None


def _hex(path: Path) -> int:
    value = _read(path)
    assert value is not None
    return int(value, 16)


def _decimal(path: Path) -> int:
    value = _read(path)
    assert value is not None
    return int(value, 10)


def _driver_name(interface: Path) -> str | None:
    driver = interface / "driver"
    return driver.resolve().name if driver.is_symlink() else None


def _endpoint(endpoint: Path) -> dict[str, Any]:
    address = _hex(endpoint / "bEndpointAddress")
    attributes = _hex(endpoint / "bmAttributes")
    transfer_type = {
        0: "control",
        1: "isochronous",
        2: "bulk",
        3: "interrupt",
    }[attributes & 0x03]
    return {
        "address": f"0x{address:02x}",
        "direction": "in" if address & 0x80 else "out",
        "transfer_type": transfer_type,
        "max_packet_size": _hex(endpoint / "wMaxPacketSize"),
        "interval": _read(endpoint / "interval", required=False),
    }


def _interface(interface: Path) -> dict[str, Any]:
    number = _hex(interface / "bInterfaceNumber")
    return {
        "number": number,
        "class": f"0x{_hex(interface / 'bInterfaceClass'):02x}",
        "subclass": f"0x{_hex(interface / 'bInterfaceSubClass'):02x}",
        "protocol": f"0x{_hex(interface / 'bInterfaceProtocol'):02x}",
        "driver": _driver_name(interface),
        "endpoints": [_endpoint(path) for path in sorted(interface.glob("ep_*"))],
    }


def discover(sysfs: Path = DEFAULT_SYSFS, *, include_serial: bool = False) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    for vendor_path in sorted(sysfs.glob("*/idVendor")):
        device = vendor_path.parent
        try:
            if _hex(vendor_path) != VID or _hex(device / "idProduct") != PID:
                continue
        except (ProbeError, ValueError):
            continue

        interfaces = [
            _interface(path)
            for path in sorted(sysfs.glob(f"{device.name}:*"))
            if (path / "bInterfaceNumber").exists()
        ]
        record: dict[str, Any] = {
            "sysfs_name": device.name,
            "usb_id": f"{VID:04x}:{PID:04x}",
            "bus": _decimal(device / "busnum"),
            "device_address": _decimal(device / "devnum"),
            "speed_mbps": _read(device / "speed", required=False),
            "product": _read(device / "product", required=False),
            "serial_redacted": not include_serial,
            "interfaces": interfaces,
        }
        if include_serial:
            record["serial"] = _read(device / "serial", required=False)
        devices.append(record)
    return devices


def topology_checks(device: dict[str, Any]) -> dict[str, bool]:
    interfaces = {item["number"]: item for item in device["interfaces"]}
    hid = interfaces.get(HID_INTERFACE)
    biometric = interfaces.get(BIOMETRIC_INTERFACE)
    hid_endpoints = {endpoint["address"] for endpoint in hid["endpoints"]} if hid else set()
    biometric_endpoints = (
        {endpoint["address"] for endpoint in biometric["endpoints"]} if biometric else set()
    )
    return {
        "has_interface_0_hid": bool(hid and hid["class"] == "0x03"),
        "interface_0_owned_by_usbhid": bool(hid and hid["driver"] == "usbhid"),
        "interface_0_has_01_81": {"0x01", "0x81"}.issubset(hid_endpoints),
        "has_interface_1_vendor": bool(biometric and biometric["class"] == "0xff"),
        "interface_1_has_83": "0x83" in biometric_endpoints,
        "interface_1_unbound": bool(biometric and biometric["driver"] is None),
    }


class Libusb:
    def __init__(self) -> None:
        name = ctypes.util.find_library("usb-1.0")
        if not name:
            raise ProbeError("libusb-1.0 runtime not found")
        self.library = ctypes.CDLL(name)
        self.library.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        self.library.libusb_init.restype = ctypes.c_int
        self.library.libusb_exit.argtypes = [ctypes.c_void_p]
        self.library.libusb_open_device_with_vid_pid.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint16,
            ctypes.c_uint16,
        ]
        self.library.libusb_open_device_with_vid_pid.restype = ctypes.c_void_p
        self.library.libusb_close.argtypes = [ctypes.c_void_p]
        self.library.libusb_kernel_driver_active.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.library.libusb_kernel_driver_active.restype = ctypes.c_int
        self.library.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.library.libusb_claim_interface.restype = ctypes.c_int
        self.library.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.library.libusb_release_interface.restype = ctypes.c_int
        self.library.libusb_error_name.argtypes = [ctypes.c_int]
        self.library.libusb_error_name.restype = ctypes.c_char_p

    def error_name(self, code: int) -> str:
        value = self.library.libusb_error_name(code)
        return value.decode("ascii") if value else f"libusb error {code}"


def claim_release(device: dict[str, Any], checks: dict[str, bool]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "attempted": False,
        "success": False,
        "interface": BIOMETRIC_INTERFACE,
        "reset_called": False,
        "configuration_changed": False,
        "kernel_driver_detached": False,
    }
    if not checks["interface_0_owned_by_usbhid"]:
        result["error"] = "MI_00 is not owned by usbhid; refusing to continue"
        return result
    if not checks["interface_1_unbound"]:
        result["error"] = "MI_01 already has a kernel driver; refusing to detach it"
        return result

    usb = Libusb()
    context = ctypes.c_void_p()
    init_status = usb.library.libusb_init(ctypes.byref(context))
    if init_status != 0:
        result["error"] = usb.error_name(init_status)
        return result

    handle: int | None = None
    try:
        handle = usb.library.libusb_open_device_with_vid_pid(context, VID, PID)
        if not handle:
            result["error"] = "device could not be opened (check permissions)"
            return result

        hid_before = usb.library.libusb_kernel_driver_active(handle, HID_INTERFACE)
        biometric_before = usb.library.libusb_kernel_driver_active(handle, BIOMETRIC_INTERFACE)
        result["hid_kernel_active_before"] = hid_before
        result["biometric_kernel_active_before"] = biometric_before
        if hid_before != 1:
            result["error"] = "libusb does not report a kernel driver on MI_00"
            return result
        if biometric_before == 1:
            result["error"] = "libusb reports a kernel driver on MI_01; refusing to detach it"
            return result

        result["attempted"] = True
        claim_status = usb.library.libusb_claim_interface(handle, BIOMETRIC_INTERFACE)
        result["claim_status"] = claim_status
        if claim_status != 0:
            result["error"] = usb.error_name(claim_status)
            return result

        release_status = usb.library.libusb_release_interface(handle, BIOMETRIC_INTERFACE)
        result["release_status"] = release_status
        if release_status != 0:
            result["error"] = usb.error_name(release_status)
            return result

        hid_after = usb.library.libusb_kernel_driver_active(handle, HID_INTERFACE)
        biometric_after = usb.library.libusb_kernel_driver_active(handle, BIOMETRIC_INTERFACE)
        result["hid_kernel_active_after"] = hid_after
        result["biometric_kernel_active_after"] = biometric_after
        result["success"] = hid_after == 1 and biometric_after != 1
        if not result["success"]:
            result["error"] = "kernel-driver state changed unexpectedly"
        return result
    finally:
        if handle:
            usb.library.libusb_close(handle)
        usb.library.libusb_exit(context)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysfs", type=Path, default=DEFAULT_SYSFS)
    parser.add_argument("--include-serial", action="store_true", help="include the device serial in output")
    parser.add_argument(
        "--claim-release",
        action="store_true",
        help="claim and immediately release MI_01 without sending transfers",
    )
    args = parser.parse_args()

    devices = discover(args.sysfs, include_serial=args.include_serial)
    report: dict[str, Any] = {
        "schema": 1,
        "safety": {
            "descriptor_source": "sysfs",
            "vendor_requests_sent": 0,
            "reset_called": False,
            "configuration_changed": False,
            "kernel_driver_detached": False,
            "serial_included": args.include_serial,
        },
        "devices": [],
    }
    success = bool(devices)
    for device in devices:
        checks = topology_checks(device)
        item: dict[str, Any] = {"descriptor": device, "checks": checks}
        success = success and all(checks.values())
        if args.claim_release:
            try:
                item["claim_release"] = claim_release(device, checks)
            except ProbeError as error:
                item["claim_release"] = {"attempted": False, "success": False, "error": str(error)}
            success = success and item["claim_release"]["success"]
        report["devices"].append(item)

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
