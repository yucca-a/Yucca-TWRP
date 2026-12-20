#!/usr/bin/env python3
"""Refresh prebuilt kernel/dtb/dtbo (and optional recovery modules) from stock recovery.img or AP_*.tar."""
import argparse
from pathlib import Path
import shutil
import subprocess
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


def refresh_prebuilt(stock_source: Path, device_tree: Path) -> dict[str, str]:
    """Unpack stock recovery.img and replace matching prebuilt kernel/dtb/dtbo files in device_tree."""
    device_tree = Path(device_tree)
    prebuilt_dir = device_tree / "prebuilt"
    prebuilt_dir.mkdir(parents=True, exist_ok=True)
    updated: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="twrp-prebuilt-") as tmp:
        work = Path(tmp)
        rec_img = extract_stock_recovery(stock_source, work)
        unpacked = work / "unpacked"
        unpacked.mkdir()
        subprocess.run(
            ["unpack_bootimg", "--boot_img", str(rec_img), "--out", str(unpacked)],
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

    if "kernel" not in updated:
        raise ValueError(f"Stock recovery image did not contain a kernel: {stock_source}")
    return updated


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stock", type=Path, required=True, help="Stock recovery.img or AP_*.tar[.md5]")
    p.add_argument("--device-tree", type=Path, required=True)
    args = p.parse_args()
    updated = refresh_prebuilt(args.stock, args.device_tree)
    print("Updated prebuilts:", ", ".join(f"{k}={v}" for k, v in sorted(updated.items())))


if __name__ == "__main__":
    main()
