#!/usr/bin/env python3
"""Package built recovery.img into twrp-<dev>.img, Odin twrp-<dev>.img.tar, and SHA256SUMS."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import tarfile

CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64}) [ *](.+)$")


def _sha256(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def write_checksums(directory: Path, output: Path | None = None, existing_sums: Path | None = None) -> Path:
    directory = Path(directory)
    output = Path(output) if output else directory / "SHA256SUMS"
    entries: dict[str, str] = {}
    if existing_sums is not None and Path(existing_sums).is_file():
        for raw in Path(existing_sums).read_text(encoding="utf-8").splitlines():
            m = CHECKSUM_LINE_RE.match(raw.strip())
            if m:
                entries[m.group(2)] = m.group(1).lower()
    files = sorted(
        p for p in directory.iterdir()
        if p.is_file() and (p.name.endswith(".img") or p.name.endswith(".img.tar"))
    )
    if not files:
        raise ValueError(f"No TWRP artifacts found in {directory}")
    for p in files:
        entries[p.name] = _sha256(p)
    lines = [f"{entries[name]}  {name}" for name in sorted(entries)]
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output


def package_device(
    device: str,
    recovery_img: Path,
    out_dir: Path,
    artifact_name: str | None = None,
) -> tuple[Path, Path, Path]:
    recovery_img = Path(recovery_img)
    if not recovery_img.is_file():
        raise ValueError(f"Missing recovery image: {recovery_img}")
    with recovery_img.open("rb") as fh:
        if fh.read(8) != b"ANDROID!":
            raise ValueError(f"Invalid recovery image magic in {recovery_img}")

    stem = (artifact_name or f"twrp-{device}").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", stem):
        raise ValueError(f"Invalid artifact name: {stem!r}")

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    img_out = out_dir / f"{stem}.img"
    tar_out = out_dir / f"{stem}.img.tar"
    shutil.copyfile(recovery_img, img_out)
    with tarfile.open(tar_out, "w", format=tarfile.GNU_FORMAT) as tar:
        tar.add(img_out, arcname="recovery.img")
    sums_out = write_checksums(out_dir)
    return img_out, tar_out, sums_out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--device")
    p.add_argument("--recovery-img", type=Path)
    p.add_argument("--out-dir", type=Path)
    p.add_argument("--artifact-name")
    p.add_argument("--merge-sums", type=Path)
    p.add_argument("--existing-sums", type=Path)
    args = p.parse_args()

    if args.merge_sums:
        sums = write_checksums(args.merge_sums, existing_sums=args.existing_sums)
        print(f"Wrote merged checksums to {sums}")
        return
    if not (args.device and args.recovery_img and args.out_dir):
        raise SystemExit("Provide --device, --recovery-img, and --out-dir (or --merge-sums)")
    img_out, tar_out, sums_out = package_device(
        args.device, args.recovery_img, args.out_dir, artifact_name=args.artifact_name
    )
    print(f"Packaged: {img_out.name}, {tar_out.name}, {sums_out.name}")


if __name__ == "__main__":
    main()
