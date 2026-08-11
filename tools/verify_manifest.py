#!/usr/bin/env python3
"""Verify hashes and sizes in an evidence manifest.

The manifest deliberately contains metadata rather than copies of the
proprietary or sensitive inputs. This script is standard-library only so it
can be run before installing any analysis dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(manifest_path: Path) -> list[str]:
    document = json.loads(manifest_path.read_text(encoding="utf-8"))
    root = manifest_path.parent.parent.parent
    failures: list[str] = []
    for item in document.get("artifacts", []):
        relative = Path(item["path"])
        path = root / relative
        if not path.is_file():
            failures.append(f"missing: {relative}")
            continue
        actual_size = path.stat().st_size
        actual_hash = sha256(path)
        if actual_size != item["size"]:
            failures.append(f"size changed: {relative}: {actual_size} != {item['size']}")
        if actual_hash != item["sha256"]:
            failures.append(f"hash changed: {relative}: {actual_hash} != {item['sha256']}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "manifest",
        nargs="?",
        type=Path,
        default=Path("evidence/manifests/input-manifest.json"),
    )
    args = parser.parse_args()
    failures = verify(args.manifest)
    if failures:
        print("manifest verification failed:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"verified {json.loads(args.manifest.read_text(encoding='utf-8'))['artifact_count']} artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
