#!/usr/bin/env python3
"""Refresh prebuilt kernel/dtb/dtbo and recovery kernel modules from stock recovery.img or AP_*.tar."""
import argparse
import gzip
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile


def _decompress_lz4(src_stream, dest: Path) -> None:
    with dest.open("wb") as out:
        with subprocess.Popen(["lz4", "-dc"], stdin=subprocess.PIPE, stdout=out) as proc:
            assert proc.stdin is not None
            try:
                shutil.copyfileobj(src_stream, proc.stdin, 1 << 20)
            finally:
                if not proc.stdin.closed:
                    proc.stdin.close()
            if proc.wait():
                raise ValueError(f"lz4 decompression failed for {dest.name}")


def extract_stock_recovery(source: Path, work_dir: Path) -> Path:
    source = Path(source)
    if not source.is_file():
        raise ValueError(f"Stock recovery source not found: {source}")
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as fh:
        head = fh.read(8)
    if head == b"ANDROID!":
        return source
    if source.name.lower().endswith((".tar", ".tar.md5")) or tarfile.is_tarfile(source):
        with tarfile.open(source, "r:") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                base = Path(member.name).name
                stem = base[:-4] if base.lower().endswith(".lz4") else base
                if stem.lower() != "recovery.img":
                    continue
                dest = work_dir / "recovery.img"
                src = tar.extractfile(member)
                if src is None:
                    continue
                with src:
                    if base.lower().endswith(".lz4"):
                        _decompress_lz4(src, dest)
                    else:
                        with dest.open("wb") as out:
                            shutil.copyfileobj(src, out, 1 << 20)
                return dest
        raise ValueError(f"No recovery.img found inside archive {source.name}")
    raise ValueError(f"Unsupported stock recovery input: {source.name}")


def _copy_if_exists(src: Path, dst: Path) -> bool:
    if src.is_file() and src.stat().st_size > 0:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        return True
    return False


def _find_unpack_bootimg(twrp_root: Path | None = None) -> list[str]:
    found = shutil.which("unpack_bootimg")
    if found:
        return [found]
    if twrp_root is not None:
        candidate = Path(twrp_root) / "system/tools/mkbootimg/unpack_bootimg.py"
        if candidate.is_file():
            return [sys.executable, str(candidate)]
    raise FileNotFoundError("unpack_bootimg not found in PATH or <twrp_root>/system/tools/mkbootimg/unpack_bootimg.py")


def _parse_newc_cpio(data: bytes) -> list[tuple[str, int, bytes]]:
    records = []
    offset = 0
    while data[offset:offset + 6] == b"070701":
        header = data[offset + 6:offset + 110]
        fields = [int(header[i:i + 8], 16) for i in range(0, 104, 8)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        start = offset + 110
        name = data[start:start + namesize - 1].decode("utf-8", errors="surrogateescape")
        start = (start + namesize + 3) & ~3
        end = start + filesize
        if end > len(data):
            raise ValueError("Truncated CPIO ramdisk")
        if name == "TRAILER!!!":
            break
        records.append((name, mode, data[start:end]))
        offset = (end + 3) & ~3
    return records


def _decompress_ramdisk(ramdisk_path: Path) -> bytes:
    raw = ramdisk_path.read_bytes()
    if raw[:6] == b"070701":
        return raw
    if raw[:4] in (b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18"):
        return subprocess.check_output(["lz4", "-dc", str(ramdisk_path)])
    if raw[:2] == b"\x1f\x8b":
        return gzip.decompress(raw)
    raise ValueError(f"Unsupported ramdisk compression magic: {raw[:8]!r}")


def refresh_modules_from_ramdisk(ramdisk_path: Path, device_tree: Path) -> int:
    """Replace recovery/root/lib/modules/* with modules extracted from stock recovery ramdisk."""
    if not ramdisk_path.is_file() or ramdisk_path.stat().st_size == 0:
        return 0
    cpio_bytes = _decompress_ramdisk(ramdisk_path)
    records = _parse_newc_cpio(cpio_bytes)
    mod_entries = []
    for name, mode, data in records:
        norm = name.lstrip("./")
        if not norm.startswith("lib/modules/"):
            continue
        if (mode >> 12) != 8:  # regular files only
            continue
        rel = norm[len("lib/modules/"):]
        if not rel or "/" in rel:
            continue
        if rel.endswith(".ko") or rel.startswith("modules."):
            mod_entries.append((rel, data))
    if not mod_entries:
        return 0

    modules_dir = Path(device_tree) / "recovery/root/lib/modules"
    modules_dir.mkdir(parents=True, exist_ok=True)
    for existing in list(modules_dir.iterdir()):
        if existing.is_file() and (existing.name.endswith(".ko") or existing.name.startswith("modules.")):
            existing.unlink()
    for rel, data in mod_entries:
        (modules_dir / rel).write_bytes(data)
    return len(mod_entries)


def refresh_prebuilt(stock_source: Path, device_tree: Path, twrp_root: Path | None = None) -> dict[str, str]:
    """Unpack stock recovery.img and replace prebuilt kernel/dtb/dtbo and recovery kernel modules."""
    device_tree = Path(device_tree)
    prebuilt_dir = device_tree / "prebuilt"
    prebuilt_dir.mkdir(parents=True, exist_ok=True)
    updated: dict[str, str] = {}
    unpack_cmd = _find_unpack_bootimg(twrp_root)

    with tempfile.TemporaryDirectory(prefix="twrp-prebuilt-") as tmp:
        work = Path(tmp)
        rec_img = extract_stock_recovery(stock_source, work)
        unpacked = work / "unpacked"
        unpacked.mkdir()
        subprocess.run(
            [*unpack_cmd, "--boot_img", str(rec_img), "--out", str(unpacked)],
            check=True,
        )

        # Kernel: match existing convention in prebuilt/ (zImage or Image)
        stock_kernel = unpacked / "kernel"
        if stock_kernel.is_file():
            for name in ("zImage", "Image"):
                if (prebuilt_dir / name).is_file():
                    _copy_if_exists(stock_kernel, prebuilt_dir / name)
                    updated["kernel"] = name
                    break
            else:
                _copy_if_exists(stock_kernel, prebuilt_dir / "Image")
                updated["kernel"] = "Image"

        # DTB: match existing convention in prebuilt/ (dtb or dtb.img)
        stock_dtb = unpacked / "dtb"
        if stock_dtb.is_file():
            for name in ("dtb.img", "dtb"):
                if (prebuilt_dir / name).is_file():
                    _copy_if_exists(stock_dtb, prebuilt_dir / name)
                    updated["dtb"] = name
                    break
            else:
                _copy_if_exists(stock_dtb, prebuilt_dir / "dtb")
                updated["dtb"] = "dtb"

        # DTBO / recovery_dtbo
        for candidate in ("recovery_dtbo", "dtbo"):
            stock_dtbo = unpacked / candidate
            if stock_dtbo.is_file():
                _copy_if_exists(stock_dtbo, prebuilt_dir / "dtbo")
                updated["dtbo"] = "dtbo"
                break

        # Kernel modules from stock recovery ramdisk (keeps .ko ABI/vermagic aligned with kernel)
        ramdisk_path = unpacked / "ramdisk"
        if ramdisk_path.is_file():
            count = refresh_modules_from_ramdisk(ramdisk_path, device_tree)
            if count:
                updated["modules"] = str(count)

    if "kernel" not in updated:
        raise ValueError(f"Stock recovery image did not contain a kernel: {stock_source}")
    return updated


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stock", type=Path, required=True, help="Stock recovery.img or AP_*.tar[.md5]")
    p.add_argument("--device-tree", type=Path, required=True)
    p.add_argument("--twrp-root", type=Path, help="Optional TWRP source root for unpack_bootimg.py")
    args = p.parse_args()
    updated = refresh_prebuilt(args.stock, args.device_tree, twrp_root=args.twrp_root)
    print("Updated prebuilts:", ", ".join(f"{k}={v}" for k, v in sorted(updated.items())))


if __name__ == "__main__":
    main()
