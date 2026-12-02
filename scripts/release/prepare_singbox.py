#!/usr/bin/env python3
"""Prepare the pinned SagerNet/sing-box runtime for bundled VLESS/Hysteria2 proxying."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import urllib.request
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
METADATA = Path(__file__).with_name("singbox-package.json")
STAGING = ROOT / "target" / "singbox-package"

PE_MACHINES = {
    "x86_64-pc-windows-msvc": 0x8664,
    "aarch64-pc-windows-msvc": 0xAA64,
}


def pe_machine(data: bytes) -> int:
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("missing PE DOS header")
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset + 6 > len(data) or data[offset : offset + 4] != b"PE\0\0":
        raise ValueError("missing PE header")
    return struct.unpack_from("<H", data, offset + 4)[0]


def prepare(target: str = "x86_64-pc-windows-msvc") -> Path:
    metadata = json.loads(METADATA.read_text(encoding="utf-8"))
    entry = metadata["targets"].get(target)
    if entry is None:
        raise ValueError(f"unsupported sing-box target: {target}")
    version = metadata["version"]
    archive_name = entry["archive"]
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{version}/{archive_name}"
    STAGING.mkdir(parents=True, exist_ok=True)
    archive_path = STAGING / archive_name
    if not archive_path.is_file():
        request = urllib.request.Request(url, headers={"User-Agent": "NyaTermPlus-Builder"})
        with urllib.request.urlopen(request, timeout=120) as response:
            archive_path.write_bytes(response.read())

    actual_hash = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    expected_hash = entry.get("sha256", "").strip().lower()
    # An unpinned archive would ship whatever the download returned.
    if not expected_hash:
        raise ValueError(f"sing-box archive SHA-256 is not pinned for {target}")
    if actual_hash != expected_hash:
        raise ValueError(
            f"sing-box archive SHA-256 mismatch: expected {expected_hash}, got {actual_hash}"
        )

    out_dir = STAGING / target
    out_dir.mkdir(parents=True, exist_ok=True)
    binary_name = "sing-box.exe" if "windows" in target else "sing-box"
    binary_bytes = None
    license_bytes = None
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.namelist():
            leaf = Path(member).name
            if leaf == binary_name:
                binary_bytes = archive.read(member)
            elif leaf.upper() == "LICENSE":
                license_bytes = archive.read(member)
    if binary_bytes is None:
        raise ValueError(f"sing-box archive missing {binary_name}")
    if target in PE_MACHINES:
        actual_machine = pe_machine(binary_bytes)
        if actual_machine != PE_MACHINES[target]:
            raise ValueError(
                f"sing-box PE machine mismatch: expected 0x{PE_MACHINES[target]:04x}, got 0x{actual_machine:04x}"
            )

    binary_out = out_dir / binary_name
    binary_out.write_bytes(binary_bytes)
    if license_bytes is not None:
        (out_dir / "sing-box-LICENSE.txt").write_bytes(license_bytes)
    return binary_out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "x86_64-pc-windows-msvc"
    prepared = prepare(target)
    print(f"Prepared sing-box at {prepared}")
