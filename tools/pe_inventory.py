#!/usr/bin/env python3
"""Produce a deterministic, metadata-only inventory of the supplied PE package.

This intentionally uses only the Python standard library. It reads headers,
imports, exports, version-like metadata, PDB paths, and the INF; it does not
disassemble or copy proprietary code into the output.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Iterable


MACHINES = {
    0x014C: "i386",
    0x8664: "x86-64",
    0x01C0: "arm",
    0xAA64: "arm64",
}


class PEError(ValueError):
    pass


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def c_string(data: bytes, offset: int) -> str:
    if not 0 <= offset < len(data):
        return ""
    end = data.find(b"\0", offset)
    if end < 0:
        end = len(data)
    return data[offset:end].decode("ascii", errors="replace")


def utf16_strings(data: bytes) -> Iterable[str]:
    # Version resources and PDB paths are UTF-16LE on Windows. Requiring a
    # printable ASCII-only string avoids dumping arbitrary binary data.
    for match in re.finditer(rb"(?:[ -~]\0){4,}", data):
        value = match.group(0).decode("utf-16le", errors="ignore").rstrip("\0")
        if value:
            yield value


def ascii_strings(data: bytes) -> Iterable[str]:
    for match in re.finditer(rb"[ -~]{4,}", data):
        yield match.group(0).decode("ascii", errors="replace")


class PEFile:
    def __init__(self, path: Path):
        self.path = path
        self.data = path.read_bytes()
        self.sections: list[dict[str, int | str]] = []
        self.directories: list[tuple[int, int]] = []
        self.machine = 0
        self.timestamp = 0
        self.optional_magic = 0
        self.image_base = 0
        self.entrypoint = 0
        self.subsystem = 0
        self._parse_headers()

    def _parse_headers(self) -> None:
        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise PEError(f"{self.path} is not a DOS PE file")
        pe_offset = u32(self.data, 0x3C)
        if pe_offset + 24 > len(self.data) or self.data[pe_offset : pe_offset + 4] != b"PE\0\0":
            raise PEError(f"{self.path} has no PE signature")
        coff = pe_offset + 4
        self.machine = u16(self.data, coff)
        section_count = u16(self.data, coff + 2)
        self.timestamp = u32(self.data, coff + 4)
        optional_size = u16(self.data, coff + 16)
        optional = coff + 20
        if optional + optional_size > len(self.data):
            raise PEError(f"{self.path} has a truncated optional header")
        self.optional_magic = u16(self.data, optional)
        if self.optional_magic == 0x10B:
            directory_count_offset = optional + 92
            directory_offset = optional + 96
            self.image_base = u32(self.data, optional + 28)
        elif self.optional_magic == 0x20B:
            directory_count_offset = optional + 108
            directory_offset = optional + 112
            self.image_base = struct.unpack_from("<Q", self.data, optional + 24)[0]
        else:
            raise PEError(f"{self.path} has unsupported optional header {self.optional_magic:#x}")
        self.entrypoint = u32(self.data, optional + 16)
        self.subsystem = u16(self.data, optional + 68)
        directory_count = u32(self.data, directory_count_offset)
        for index in range(min(directory_count, 16)):
            offset = directory_offset + index * 8
            if offset + 8 > optional + optional_size:
                break
            self.directories.append((u32(self.data, offset), u32(self.data, offset + 4)))

        section_offset = optional + optional_size
        for index in range(section_count):
            offset = section_offset + index * 40
            if offset + 40 > len(self.data):
                raise PEError(f"{self.path} has a truncated section table")
            name = self.data[offset : offset + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
            self.sections.append(
                {
                    "name": name,
                    "virtual_size": u32(self.data, offset + 8),
                    "virtual_address": u32(self.data, offset + 12),
                    "raw_size": u32(self.data, offset + 16),
                    "raw_offset": u32(self.data, offset + 20),
                }
            )

    def rva_offset(self, rva: int) -> int | None:
        if rva == 0:
            return None
        for section in self.sections:
            start = int(section["virtual_address"])
            size = max(int(section["virtual_size"]), int(section["raw_size"]))
            if start <= rva < start + size:
                offset = int(section["raw_offset"]) + rva - start
                return offset if offset < len(self.data) else None
        # RVAs in the PE headers may refer directly to the file headers.
        if rva < len(self.data):
            return rva
        return None

    def _directory(self, index: int) -> tuple[int, int]:
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def exports(self) -> list[str]:
        rva, size = self._directory(0)
        offset = self.rva_offset(rva)
        if offset is None or offset + 40 > len(self.data):
            return []
        names_count = u32(self.data, offset + 24)
        names_rva = u32(self.data, offset + 32)
        names_offset = self.rva_offset(names_rva)
        if names_offset is None:
            return []
        names: list[str] = []
        for index in range(min(names_count, 10000)):
            entry = names_offset + index * 4
            if entry + 4 > len(self.data):
                break
            name = c_string(self.data, self.rva_offset(u32(self.data, entry)) or 0)
            if name:
                names.append(name)
        return sorted(names)

    def imports(self) -> dict[str, list[str]]:
        rva, _ = self._directory(1)
        offset = self.rva_offset(rva)
        if offset is None:
            return {}
        result: dict[str, list[str]] = {}
        thunk_size = 8 if self.optional_magic == 0x20B else 4
        ordinal_flag = 1 << (63 if thunk_size == 8 else 31)
        for index in range(10000):
            descriptor = offset + index * 20
            if descriptor + 20 > len(self.data):
                break
            original_thunk = u32(self.data, descriptor)
            name_rva = u32(self.data, descriptor + 12)
            first_thunk = u32(self.data, descriptor + 16)
            if not any((original_thunk, name_rva, first_thunk)):
                break
            name_offset = self.rva_offset(name_rva)
            dll = c_string(self.data, name_offset) if name_offset is not None else "<invalid>"
            thunk_rva = original_thunk or first_thunk
            thunk_offset = self.rva_offset(thunk_rva)
            symbols: list[str] = []
            if thunk_offset is not None:
                for thunk_index in range(100000):
                    item = thunk_offset + thunk_index * thunk_size
                    if item + thunk_size > len(self.data):
                        break
                    value = int.from_bytes(self.data[item : item + thunk_size], "little")
                    if value == 0:
                        break
                    if value & ordinal_flag:
                        symbols.append(f"ordinal:{value & 0xffff}")
                    else:
                        hint_name = self.rva_offset(value)
                        if hint_name is None or hint_name + 2 > len(self.data):
                            symbols.append("<invalid>")
                        else:
                            symbols.append(c_string(self.data, hint_name + 2))
            result[dll] = sorted(symbols)
        return dict(sorted(result.items()))

    def metadata_strings(self) -> dict[str, list[str]]:
        values = set(ascii_strings(self.data)) | set(utf16_strings(self.data))
        versions = sorted({v for value in values for v in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", value)})
        pdb_paths = sorted({value for value in values if value.lower().endswith(".pdb") or ".pdb\\" in value.lower()})
        return {"version_candidates": versions, "pdb_paths": pdb_paths}

    def record(self, role: str) -> dict[str, object]:
        digest = hashlib.sha256(self.data).hexdigest()
        return {
            "path": self.path.as_posix(),
            "size": len(self.data),
            "sha256": digest,
            "machine": MACHINES.get(self.machine, f"unknown:{self.machine:#06x}"),
            "coff_timestamp": self.timestamp,
            "coff_timestamp_utc": datetime.fromtimestamp(self.timestamp, timezone.utc).isoformat(),
            "optional_header": "PE32+" if self.optional_magic == 0x20B else "PE32",
            "image_base": f"0x{self.image_base:x}",
            "entrypoint_rva": f"0x{self.entrypoint:x}",
            "subsystem": self.subsystem,
            "sections": self.sections,
            "exports": self.exports(),
            "imports": self.imports(),
            "metadata": self.metadata_strings(),
            "role": role,
        }


ROLES = {
    "synaWudfBioUsb132.dll": "UMDF1 sensor/protocol/USB driver",
    "synaFpAdapter132.dll": "Windows Biometric Framework sensor/engine/storage adapter",
    "WBFResetService132.exe": "sensor reset service",
    "synaFpCoInstaller132.dll": "installation co-installer",
    "WudfUpdate_01011.dll": "Microsoft UMDF 1.11 installer component",
    "SynaCP132.dll": "legacy Windows credential provider",
    "KensingtonFingerprintApplication.exe": "32-bit management UI",
}


def inf_inventory(path: Path) -> dict[str, object]:
    text = path.read_text(encoding="utf-8", errors="replace")
    bindings = sorted(
        set(
            re.findall(
                r"USB\\VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})&MI_([0-9A-Fa-f]{2})",
                text,
                flags=re.IGNORECASE,
            )
        )
    )
    return {
        "path": path.as_posix(),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "driver_version": (re.search(r"(?im)^\s*DriverVer\s*=\s*[^,]+,\s*([^;\s]+)", text) or [None, None])[1],
        "bindings": [
            {"vid": int(vid, 16), "pid": int(pid, 16), "physical_interface": int(interface, 16)}
            for vid, pid, interface in bindings
        ],
        "umdf_library_version": (re.search(r"UmdfLibraryVersion\s*=\s*([^\s;]+)", text, re.I) or [None, None])[1],
        "driver_clsid": (re.search(r"DriverCLSID\s*=\s*\"?([^\"\s]+)", text, re.I) or [None, None])[1],
        "service_binary": (re.search(r"ServiceBinary\s*=\s*([^\r\n]+)", text, re.I) or [None, None])[1],
        "services": sorted(set(re.findall(r"(?im)^\s*AddService\s*=\s*([^,\s]+)", text))),
        "pairing_registry_path": "Software\\Synaptics\\PairingData" if "Software\\Synaptics\\PairingData" in text else None,
    }


def build_inventory(package_dir: Path, inf_path: Path) -> dict[str, object]:
    records = []
    for path in sorted(package_dir.iterdir(), key=lambda value: value.name.lower()):
        if path.suffix.lower() not in {".dll", ".exe"}:
            continue
        try:
            records.append(PEFile(path).record(ROLES.get(path.name, "unclassified PE")))
        except PEError as error:
            records.append({"path": path.as_posix(), "error": str(error)})
    return {
        "schema": 1,
        "package_dir": package_dir.as_posix(),
        "inf": inf_inventory(inf_path),
        "binaries": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package_dir", type=Path)
    parser.add_argument("--inf", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    document = build_inventory(args.package_dir, args.inf)
    rendered = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
