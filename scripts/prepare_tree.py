#!/usr/bin/env python3
"""Clone pinned upstream TWRP trees, apply overlays/patches, and optionally disable crypto."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from refresh_prebuilt import refresh_prebuilt

TEXT_EXTS = {".mk", ".prop", ".rc", ".fstab", ".sh", ".xml", ".json", ".txt", ".dependencies"}


def _clone_pinned(repo: str, branch: str, commit: str, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "clone", "--branch", branch, "--single-branch", repo, str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "--detach", commit], check=True)


def adapt_derived_tree(tree_dir: Path, src_dev: str, dst_dev: str, src_model_prefix: str = "SM-S921",
                       dst_model_prefix: str = "SM-S926") -> None:
    """Rename device-specific filenames and identifiers when deriving e2q from e1q."""
    tree_dir = Path(tree_dir)
    # Rename matching files (deepest first not required for top-level mk files, handle all paths)
    for path in sorted(tree_dir.rglob(f"*{src_dev}*"), key=lambda p: len(p.parts), reverse=True):
        if ".git" in path.parts:
            continue
        new_name = path.name.replace(src_dev, dst_dev)
        path.rename(path.with_name(new_name))

    for path in tree_dir.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in TEXT_EXTS and path.name not in ("Android.mk", "BoardConfig.mk", "device.mk"):
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        updated = content.replace(src_dev, dst_dev).replace(src_dev.upper(), dst_dev.upper())
        if src_model_prefix and dst_model_prefix:
            updated = updated.replace(src_model_prefix, dst_model_prefix)
        if updated != content:
            path.write_text(updated, encoding="utf-8")


def apply_overlay(overlay_dir: Path, dest_dir: Path) -> int:
    count = 0
    if not overlay_dir.is_dir():
        return count
    for src in sorted(overlay_dir.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(overlay_dir)
        dst = dest_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        count += 1
    return count


def apply_patches(patches_dir: Path, dest_dir: Path) -> int:
    count = 0
    if not patches_dir.is_dir():
        return count
    for patch in sorted(patches_dir.glob("*.patch")):
        subprocess.run(
            ["git", "-C", str(dest_dir), "apply", "--whitespace=nowarn", str(patch.resolve())],
            check=True,
        )
        count += 1
    return count


def disable_crypto_in_board_config(board_config: Path) -> bool:
    """Disable TW_INCLUDE_CRYPTO flags in BoardConfig.mk for prompt-free decrypted-Data TWRP."""
    if not board_config.is_file():
        return False
    original = board_config.read_text(encoding="utf-8")
    pattern = re.compile(
        r"^(\s*(?:TW_INCLUDE_CRYPTO|TW_INCLUDE_CRYPTO_FBE|TW_INCLUDE_FBE_METADATA_DECRYPT|TW_USE_FSCRYPT_POLICY)\s*:?=\s*).*$",
        re.M,
    )

    def repl(match: re.Match) -> str:
        key = match.group(1)
        if "TW_USE_FSCRYPT_POLICY" in key:
            return f"# {match.group(0)}  # disabled by Yucca-TWRP"
        return f"{key}false"

    updated = pattern.sub(repl, original)
    marker = "# Yucca-TWRP: disable_crypto override\n"
    if marker not in updated:
        updated = updated.rstrip() + "\n\n" + marker
        updated += "TW_INCLUDE_CRYPTO := false\n"
        updated += "TW_INCLUDE_CRYPTO_FBE := false\n"
        updated += "TW_INCLUDE_FBE_METADATA_DECRYPT := false\n"
    if updated != original:
        board_config.write_text(updated, encoding="utf-8")
        return True
    return False


def ensure_prebuilt_present(tree_dir: Path, device: str, required: bool) -> None:
    if not required:
        return
    prebuilt = tree_dir / "prebuilt"
    has_kernel = any((prebuilt / name).is_file() for name in ("Image", "zImage"))
    if not has_kernel:
        raise ValueError(
            f"{device} requires its own stock prebuilt kernel/dtb/dtbo. "
            f"Pass --stock-prebuilt / stock_recovery_url or place files in devices/{device}/overlay/prebuilt/."
        )


def prepare_tree(
    config: dict,
    device: str,
    twrp_root: Path,
    devices_dir: Path,
    *,
    disable_crypto: bool = False,
    stock_prebuilt: Path | None = None,
    skip_clone: bool = False,
) -> Path:
    dev_cfg = config["devices"][device]
    twrp_root = Path(twrp_root)
    devices_dir = Path(devices_dir)
    tree_dir = twrp_root / dev_cfg["upstream"]["target_path"]

    if not skip_clone:
        for common_cfg in config.get("common", {}).values():
            _clone_pinned(
                common_cfg["repo"],
                common_cfg["branch"],
                common_cfg["commit"],
                twrp_root / common_cfg["target_path"],
            )
        up = dev_cfg["upstream"]
        _clone_pinned(up["repo"], up["branch"], up["commit"], tree_dir)

    if dev_cfg.get("derived_from"):
        adapt_derived_tree(tree_dir, dev_cfg["derived_from"], device)

    apply_overlay(devices_dir / device / "overlay", tree_dir)
    apply_patches(devices_dir / "common" / "patches", tree_dir)
    apply_patches(devices_dir / device / "patches", tree_dir)

    if stock_prebuilt is not None:
        refresh_prebuilt(stock_prebuilt, tree_dir, twrp_root=twrp_root)

    # Note: e2q is derived from e1q, so enforce an explicit e2q prebuilt if none was supplied
    overlay_prebuilt = devices_dir / device / "overlay" / "prebuilt"
    if dev_cfg.get("requires_stock_prebuilt") and stock_prebuilt is None:
        has_overlay_kernel = any((overlay_prebuilt / n).is_file() for n in ("Image", "zImage"))
        if not has_overlay_kernel:
            raise ValueError(
                f"{device} requires stock prebuilt kernel/dtb/dtbo via stock_recovery_url "
                f"or devices/{device}/overlay/prebuilt/."
            )
    ensure_prebuilt_present(tree_dir, device, bool(dev_cfg.get("requires_stock_prebuilt")))

    if disable_crypto:
        disable_crypto_in_board_config(tree_dir / "BoardConfig.mk")

    return tree_dir


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--twrp-root", type=Path, required=True)
    p.add_argument("--devices-dir", type=Path, required=True)
    p.add_argument("--disable-crypto", action="store_true")
    p.add_argument("--stock-prebuilt", type=Path)
    args = p.parse_args()

    config = json.loads(args.config.read_text(encoding="utf-8"))
    tree_dir = prepare_tree(
        config,
        args.device,
        args.twrp_root,
        args.devices_dir,
        disable_crypto=args.disable_crypto,
        stock_prebuilt=args.stock_prebuilt,
    )
    print(f"Prepared TWRP tree for {args.device} at {tree_dir}")


if __name__ == "__main__":
    main()
