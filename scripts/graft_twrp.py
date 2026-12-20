#!/usr/bin/env python3
"""Stream stock recovery/vendor_boot from Samsung FUS and graft TWRP into Odin .tar packages."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
import zlib

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import fetch_stock_recovery
import package_release

BOOT_MAGIC = b"ANDROID!"
VENDOR_BOOT_MAGIC = b"VNDRBOOT"
GZIP_MAGIC = b"\x1f\x8b"
CPIO_MAGIC = b"070701"
LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"
LZ4_FRAME_MAGIC = b"\x04\x22\x4d\x18"

_IDENTITY_PROP_KEYS = {
    b"ro.build.product",
    b"ro.build.fingerprint",
    b"ro.build.ab_update",
    b"ro.build.flavor",
    b"ro.build.description",
    b"ro.board.platform",
    b"ro.boot.dynamic_partitions",
    b"ro.display.series",
    b"vendor.usb.controller",
    b"sys.usb.controller",
    b"vendor.usb.product_string",
    b"bluetooth.device.default_name",
}
_IDENTITY_PRODUCT_SUFFIXES = {b"device", b"model", b"name", b"brand", b"manufacturer", b"board"}
_TARGET_PROP_FILES = {"prop.default", "default.prop", "system/etc/prop.default"}

RECOVERY_TARGETS = [
    ("S23", "dm1q", "SM-S9110", "CHC", "S23"),
    ("S23", "dm2q", "SM-S9160", "CHC", "S23Plus"),
    ("S23", "dm3q", "SM-S9180", "CHC", "S23Ultra"),
    ("S24", "e1q", "SM-S9210", "CHC", "S24"),
    ("S24", "e2q", "SM-S9260", "CHC", "S24Plus"),
    ("S24", "e3q", "SM-S9280", "CHC", "S24Ultra"),
    ("Fold6", "q6q", "SM-F9560", "CHC", "Fold6-CHC"),
    ("Fold6", "q6q", "SM-F956B", "EUX", "Fold6-EUX"),
]

S25_TARGETS = [
    (
        "S25", "pa1q", "SM-S9310", "CHC", "S25",
        "https://dl.twrp.me/pa1q/twrp-3.7.1_12-3-pa1q.img",
        "https://dl.twrp.me/pa1q/twrp-3.7.1_12-3-pa1q.img.html",
        "32258f65d03774c903152ab38216c3e6883180c3272cc32528f50703b9f563e7",
    ),
    (
        "S25", "pa2q", "SM-S9360", "CHC", "S25Plus",
        "https://dl.twrp.me/pa2q/twrp-3.7.1_12-3-pa2q.img",
        "https://dl.twrp.me/pa2q/twrp-3.7.1_12-3-pa2q.img.html",
        "7e11f236d6a6c0b956b00f1147463686353277a982e1496901980d0c95443481",
    ),
    (
        "S25", "pa3q", "SM-S9380", "CHC", "S25Ultra",
        "https://dl.twrp.me/pa3q/twrp-3.7.1_12-3-pa3q.img",
        "https://dl.twrp.me/pa3q/twrp-3.7.1_12-3-pa3q.img.html",
        "84e233978a6a4b3ec11138eb7497bb8e0037b019aa82994417d9a77bf86f3e07",
    ),
]


def _cpio_entries(archive: bytes):
    offset = 0
    while archive[offset:offset + 6] == CPIO_MAGIC:
        header = archive[offset + 6:offset + 110]
        fields = [int(header[i:i + 8], 16) for i in range(0, 104, 8)]
        start = offset + 110
        name = archive[start:start + fields[11] - 1].decode()
        start = (start + fields[11] + 3) & ~3
        end = start + fields[6]
        if end > len(archive):
            raise ValueError("Truncated ramdisk CPIO")
        yield name, fields, archive[start:end]
        offset = (end + 3) & ~3
        if name == "TRAILER!!!":
            return
    raise ValueError("Invalid newc CPIO archive")


def _cpio_pack(records) -> bytearray:
    out = bytearray()
    for name, fields, data in records:
        filename = name.encode() + b"\x00"
        f = list(fields)
        f[6], f[11] = len(data), len(filename)
        out.extend(CPIO_MAGIC + b"".join(f"{v:08x}".encode() for v in f) + filename)
        out.extend(bytes(-len(out) % 4))
        out.extend(data)
        out.extend(bytes(-len(out) % 4))
    return out


def _detect_comp(path: Path) -> str:
    head = path.read_bytes()[:6]
    if head.startswith(CPIO_MAGIC):
        return "cpio"
    if head.startswith(GZIP_MAGIC):
        return "gzip"
    return "lz4"


def _read_cpio_bytes(path: Path) -> bytes:
    comp = _detect_comp(path)
    if comp == "cpio":
        return path.read_bytes()
    if comp == "gzip":
        return gzip.decompress(path.read_bytes())
    return subprocess.check_output(["lz4", "-dc", str(path)])


def _write_cpio_bytes(data: bytes | bytearray, dest: Path, comp: str) -> None:
    if comp == "cpio":
        dest.write_bytes(data)
    elif comp == "gzip":
        dest.write_bytes(gzip.compress(bytes(data), compresslevel=9))
    else:
        with dest.open("wb") as out:
            subprocess.run(["lz4", "-l", "-12", "-c"], input=data, stdout=out, check=True)


def _patch_fstab(data: bytes, *, avb: bool = False, decrypt: bool = False) -> bytes:
    def _line(match):
        opts = match[4].split(b",")
        flags = match[6].split(b",")
        remove = {b"avb", b"avb_keys", b"verify", b"verifyatboot"} if avb else set()
        encrypt_flags = {
            b"fileencryption", b"metadata_encryption", b"forceencrypt",
            b"forcefdeorfbe", b"encryptable", b"keydirectory",
            b"wrappedkey", b"inlinecrypt_optimized",
        }
        allow_format = False
        if match[2] == b"/data" and decrypt:
            opts = [o for o in opts if o != b"inlinecrypt"]
            names = {f.partition(b"=")[0] for f in flags}
            allow_format = bool(names & encrypt_flags)
            remove |= encrypt_flags
        elif decrypt and match[2] == b"/metadata":
            remove.add(b"wrappedkey")
        keep = [f for f in flags if f.partition(b"=")[0] not in remove]
        if allow_format and b"formattable" not in keep and b"recoveryonly" not in keep:
            keep.append(b"formattable")
        return (
            match[1] + match[2] + match[3] + (b",".join(opts) or b"defaults")
            + match[5] + (b",".join(keep) or b"defaults")
        )
    return re.sub(rb"(?m)^([ \t]*[^#\s]+[ \t]+)(\S+)([ \t]+\S+[ \t]+)(\S+)([ \t]+)([^\s#]+)", _line, data)


def _is_identity_prop(key: bytes) -> bool:
    return (
        (key.startswith(b"ro.product.") and key.rsplit(b".", 1)[1] in _IDENTITY_PRODUCT_SUFFIXES)
        or key.endswith(b".build.fingerprint")
        or key.startswith(b"ro.virtual_ab.")
        or key in _IDENTITY_PROP_KEYS
    )


def _unpack_bootimg(image: Path, out_dir: Path) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = subprocess.check_output(
        ["unpack_bootimg", "--boot_img", str(image), "--out", str(out_dir), "--format", "mkbootimg", "-0"]
    )
    return raw.rstrip(b"\x00").decode().split("\x00")


def _parse_vendor_ramdisk_fragments(mkbootimg_args: list[str]):
    fragments = []
    cur_type, cur_name = "", ""
    i = 0
    while i < len(mkbootimg_args):
        arg = mkbootimg_args[i]
        if arg == "--ramdisk_type" and i + 1 < len(mkbootimg_args):
            cur_type = mkbootimg_args[i + 1]
            i += 2
        elif arg == "--ramdisk_name" and i + 1 < len(mkbootimg_args):
            cur_name = mkbootimg_args[i + 1]
            i += 2
        elif arg == "--vendor_ramdisk_fragment" and i + 1 < len(mkbootimg_args):
            fragments.append((cur_type, cur_name, Path(mkbootimg_args[i + 1])))
            cur_type, cur_name = "", ""
            i += 2
        else:
            i += 1
    return fragments


def graft_recovery(
    stock_recovery: Path,
    twrp_template: Path,
    out_img: Path,
    avbtool: str,
    *,
    device: str,
    model: str,
    avb: bool = True,
    decrypt: bool = True,
) -> None:
    stock_size = stock_recovery.stat().st_size
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        stock_dir, twrp_dir = work / "stock", work / "twrp"
        stock_args = _unpack_bootimg(stock_recovery, stock_dir)
        _unpack_bootimg(twrp_template, twrp_dir)

        stock_rd, twrp_rd = stock_dir / "ramdisk", twrp_dir / "ramdisk"
        stock_comp = _detect_comp(stock_rd)
        stock_records = list(_cpio_entries(_read_cpio_bytes(stock_rd)))
        twrp_records = list(_cpio_entries(_read_cpio_bytes(twrp_rd)))

        trailer = twrp_records[-1]
        records = [r for r in twrp_records[:-1] if not r[0].startswith("lib/modules/")]

        stock_prop_raw = None
        for cand in ("prop.default", "system/etc/prop.default"):
            for name, fields, data in stock_records[:-1]:
                if name == cand and (fields[1] >> 12) == 8:
                    stock_prop_raw = data
                    break
            if stock_prop_raw is not None:
                break

        values: dict[bytes, bytes] = {}
        if stock_prop_raw:
            for line in stock_prop_raw.splitlines():
                if b"=" in line and not line.startswith(b"#"):
                    k, v = line.split(b"=", 1)
                    if _is_identity_prop(k):
                        values[k] = v
        values[b"ro.product.device"] = device.encode()
        values[b"ro.product.model"] = model.encode()

        for idx, (name, fields, data) in enumerate(records):
            if (fields[1] >> 12) == 8 and name in _TARGET_PROP_FILES:
                lines = [ln for ln in data.splitlines() if not _is_identity_prop(ln.partition(b"=")[0])]
                records[idx] = (name, fields, b"\n".join([*lines, *(k + b"=" + v for k, v in values.items())]) + b"\n")
            elif (avb or decrypt) and (fields[1] >> 12) == 8:
                base = Path(name).name
                if base == "recovery.fstab" or base.startswith("fstab."):
                    records[idx] = (name, fields, _patch_fstab(data, avb=avb, decrypt=decrypt))

        existing = {r[0] for r in records}
        stock_nodes = {n: (f, d) for n, f, d in stock_records[:-1]}
        stock_mods = [r for r in stock_records[:-1] if r[0].startswith("lib/modules/")]
        inode = max((f[0] for _, f, _ in records), default=0)

        if stock_mods:
            for dname in ("lib", "lib/modules"):
                if dname not in existing:
                    inode += 1
                    if dname in stock_nodes:
                        df = list(stock_nodes[dname][0])
                        df[0], df[4] = inode, 1
                        records.append((dname, df, b""))
                    else:
                        records.append((dname, [inode, 0o040755, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], b""))
                    existing.add(dname)
            shared = {
                (sf[0], sf[7], sf[8]): sd
                for _, sf, sd in stock_records[:-1]
                if (sf[1] >> 12) == 8 and sf[4] > 1 and sd
            }
            copied = {}
            for name, fields, data in stock_mods:
                fc = list(fields)
                if fc[4] != 1:
                    if (fc[1] >> 12) == 8 and not data:
                        data = shared[(fc[0], fc[7], fc[8])]
                    fc[4] = 1
                inode += 1
                fc[0] = inode
                records.append((name, fc, data))
                copied[name] = (fc, data)
            rec_l, std_l = "lib/modules/modules.load.recovery", "lib/modules/modules.load"
            if rec_l in copied and std_l not in copied:
                sf, sd = copied[rec_l]
                inode += 1
                records.append((std_l, [inode, *sf[1:]], sd))
            elif std_l in copied and rec_l not in copied:
                sf, sd = copied[std_l]
                inode += 1
                records.append((rec_l, [inode, *sf[1:]], sd))

        records.append(trailer)
        grafted = _cpio_pack(records)
        _write_cpio_bytes(grafted, stock_rd, stock_comp)

        cand = work / "recovery.img"
        subprocess.run(["mkbootimg", *stock_args, "--output", str(cand)], check=True)
        if cand.stat().st_size >= stock_size - 65536:
            raise ValueError(f"Grafted recovery ({cand.stat().st_size}) exceeds partition ({stock_size})")
        subprocess.run(
            [
                avbtool, "add_hash_footer",
                "--image", str(cand),
                "--partition_name", "recovery",
                "--partition_size", str(stock_size),
                "--hash_algorithm", "sha256",
                "--salt", hashlib.sha256(grafted).hexdigest(),
            ],
            check=True,
        )
        if cand.stat().st_size != stock_size:
            raise ValueError("Final recovery size mismatch")
        verify_dir = work / "verify"
        _unpack_bootimg(cand, verify_dir)
        if _read_cpio_bytes(verify_dir / "ramdisk") != bytes(grafted):
            raise ValueError("Recovery ramdisk round-trip mismatch")
        shutil.copyfile(cand, out_img)


def graft_vendor_boot(
    stock_vb: Path,
    twrp_vb: Path,
    out_img: Path,
    avbtool: str,
    *,
    avb: bool = True,
    decrypt: bool = True,
) -> None:
    stock_size = stock_vb.stat().st_size
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        stock_dir, twrp_dir = work / "stock", work / "twrp"
        stock_args = _unpack_bootimg(stock_vb, stock_dir)
        twrp_args = _unpack_bootimg(twrp_vb, twrp_dir)

        s_frags = _parse_vendor_ramdisk_fragments(stock_args)
        plat_path = [p for t, _, p in s_frags if t in {"1", "platform"}][0]
        rec_path = [p for t, _, p in s_frags if t in {"2", "recovery"}][0]

        t_frags = _parse_vendor_ramdisk_fragments(twrp_args)
        t_rec = [p for t, _, p in t_frags if t in {"2", "recovery"}]
        if not t_rec:
            t_rec = [p for t, _, p in t_frags if t not in {"1", "platform"}]
        twrp_rec_path = t_rec[0] if t_rec else (twrp_dir / "vendor_ramdisk")

        plat_records = list(_cpio_entries(_read_cpio_bytes(plat_path)))
        trailer = plat_records[-1]
        patched = []
        for name, fields, data in plat_records[:-1]:
            if Path(name).name.startswith("fstab.") and (fields[1] >> 12) == 8:
                data = _patch_fstab(data, avb=avb, decrypt=decrypt)
            patched.append((name, fields, data))
        patched.append(trailer)
        plat_data = _cpio_pack(patched)
        _write_cpio_bytes(plat_data, plat_path, "lz4")

        twrp_rec_bytes = twrp_rec_path.read_bytes()
        rec_path.write_bytes(twrp_rec_bytes)

        cand = work / "vendor_boot.img"
        subprocess.run(["mkbootimg", *stock_args, "--vendor_boot", str(cand)], check=True)
        subprocess.run(
            [
                avbtool, "add_hash_footer",
                "--image", str(cand),
                "--partition_name", "vendor_boot",
                "--partition_size", str(stock_size),
                "--hash_algorithm", "sha256",
                "--salt", hashlib.sha256(twrp_rec_bytes).hexdigest(),
            ],
            check=True,
        )
        if cand.stat().st_size != stock_size:
            raise ValueError("Final vendor_boot size mismatch")
        verify_dir = work / "verify"
        _unpack_bootimg(cand, verify_dir)
        if (verify_dir / rec_path.name).read_bytes() != twrp_rec_bytes:
            raise ValueError("vendor_boot recovery ramdisk round-trip mismatch")
        shutil.copyfile(cand, out_img)


def stream_fus_image(model: str, region: str, target_name: str, out_path: Path) -> str:
    """Stream-extract a single image (recovery.img or vendor_boot.img) from Samsung FUS AP tar."""
    sl = fetch_stock_recovery._import_samloader()
    fetch_stock_recovery._use_bifrost_auth(sl)
    version = sl.get_latest_version(model, region)
    print(f"  [FUS] {model}/{region} -> {version}", flush=True)
    session = sl.FusSession()
    info = sl.perform_inform(session, version, model, region)
    full_path = info["path"] + info["filename"]
    dec_key = sl.derive_key(version, model, region, info["logic_value"], info["is_enc4"])
    sl.perform_init(session, info["filename"])
    total_size = int(info["size"])

    if info["is_enc4"]:
        def read_plain(start: int, end: int):
            return fetch_stock_recovery._fus_read_decrypted_range(
                session, full_path, total_size, dec_key, start, end
            )
    else:
        def read_plain(start: int, end: int):
            return fetch_stock_recovery._fus_http_range(session, full_path, start, end)

    tail_len = min(131072, total_size)
    tail, _ = read_plain(total_size - tail_len, total_size - 1)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise RuntimeError("ZIP EOCD not found")
    cd_size, cd_off = struct.unpack_from("<II", tail, eocd + 12)
    if cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        loc = tail.rfind(b"PK\x06\x07", 0, eocd)
        z64_off = struct.unpack_from("<Q", tail, loc + 8)[0]
        z64, _ = read_plain(z64_off, z64_off + 55)
        cd_size, cd_off = struct.unpack_from("<QQ", z64, 40)

    cd, _ = read_plain(cd_off, cd_off + cd_size - 1)
    ap_entry = None
    pos = 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        comp_method = struct.unpack_from("<H", cd, pos + 10)[0]
        comp_sz, uncomp_sz = struct.unpack_from("<II", cd, pos + 20)
        nlen, elen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        lh_off = struct.unpack_from("<I", cd, pos + 42)[0]
        name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        extra = cd[pos + 46 + nlen:pos + 46 + nlen + elen]
        if 0xFFFFFFFF in (comp_sz, uncomp_sz, lh_off):
            ep = 0
            while ep + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, ep)
                if hid == 0x0001:
                    fpos = ep + 4
                    if uncomp_sz == 0xFFFFFFFF:
                        uncomp_sz = struct.unpack_from("<Q", extra, fpos)[0]; fpos += 8
                    if comp_sz == 0xFFFFFFFF:
                        comp_sz = struct.unpack_from("<Q", extra, fpos)[0]; fpos += 8
                    if lh_off == 0xFFFFFFFF:
                        lh_off = struct.unpack_from("<Q", extra, fpos)[0]
                    break
                ep += 4 + hsz
        if Path(name).name.startswith("AP_") and name.endswith((".tar", ".tar.md5")):
            ap_entry = (comp_method, comp_sz, lh_off)
            break
        pos += 46 + nlen + elen + clen
    if not ap_entry:
        raise RuntimeError("AP_*.tar.md5 not found in FUS ZIP")

    comp_method, comp_sz, lh_off = ap_entry
    lh, _ = read_plain(lh_off, lh_off + 29)
    lnlen, lelen = struct.unpack_from("<HH", lh, 26)
    data_start = lh_off + 30 + lnlen + lelen
    data_end = data_start + comp_sz

    # Stream-decompress AP tar until target_name (.img or .img.lz4) is extracted
    want_names = {target_name, target_name + ".lz4"}
    decomp = zlib.decompressobj(-zlib.MAX_WBITS) if comp_method == zipfile.ZIP_DEFLATED else None
    buf = bytearray()
    cur_off = data_start
    chunk = 1 << 20
    bytes_in = 0

    def fill(min_bytes: int):
        nonlocal cur_off, bytes_in
        while len(buf) < min_bytes and cur_off < data_end:
            end = min(cur_off + chunk - 1, data_end - 1)
            raw, _ = read_plain(cur_off, end)
            cur_off += len(raw)
            bytes_in += len(raw)
            buf.extend(decomp.decompress(raw) if decomp else raw)

    def discard(n: int):
        nonlocal buf
        rem = n
        while rem > 0:
            if not buf:
                fill(min(rem, chunk))
                if not buf:
                    break
            take = min(rem, len(buf))
            del buf[:take]
            rem -= take

    while True:
        fill(512)
        if len(buf) < 512:
            raise RuntimeError(f"{target_name} not found in AP tar")
        hdr = bytes(buf[:512])
        del buf[:512]
        if hdr == b"\x00" * 512:
            raise RuntimeError(f"{target_name} not found before EOF in AP tar")
        mname = hdr[:100].split(b"\x00", 1)[0].decode("utf-8", "replace")
        size_field = hdr[124:136].split(b"\x00", 1)[0].strip()
        msize = int(size_field, 8) if size_field else 0
        pad = (-msize) % 512
        base = Path(mname).name
        if base in want_names:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if base.endswith(".lz4"):
                with out_path.open("wb") as out_f:
                    proc = subprocess.Popen(["lz4", "-dc"], stdin=subprocess.PIPE, stdout=out_f)
                    assert proc.stdin is not None
                    rem = msize
                    while rem > 0:
                        if not buf:
                            fill(min(rem, chunk))
                        take = min(rem, len(buf))
                        proc.stdin.write(buf[:take])
                        del buf[:take]
                        rem -= take
                    proc.stdin.close()
                    if proc.wait():
                        raise RuntimeError(f"lz4 decode failed for {base}")
            else:
                with out_path.open("wb") as out_f:
                    rem = msize
                    while rem > 0:
                        if not buf:
                            fill(min(rem, chunk))
                        take = min(rem, len(buf))
                        out_f.write(buf[:take])
                        del buf[:take]
                        rem -= take
            print(f"  [FUS] Extracted {target_name} ({out_path.stat().st_size / (1 << 20):.1f} MiB) after {bytes_in / (1 << 20):.1f} MiB", flush=True)
            return version
        discard(msize + pad)


def download_verified(url: str, dest: Path, expected_sha: str, referer: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
    if referer:
        headers["Referer"] = referer
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=180) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, 1 << 20)
    with dest.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != expected_sha:
        raise ValueError(f"SHA256 mismatch for {dest.name}: expected {expected_sha}, got {actual}")
    return dest


def pack_tar(img: Path, arcname: str, tar_out: Path) -> None:
    tar_out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_out, "w", format=tarfile.GNU_FORMAT) as tar:
        tar.add(img, arcname=arcname)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--universal-img", type=Path, required=True)
    p.add_argument("--avbtool", default="avbtool")
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--series", default="all", choices=("all", "s23", "s24", "s25", "fold6"))
    args = p.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        for series, dev, model, region, label in RECOVERY_TARGETS:
            if args.series != "all" and series.lower() != args.series:
                continue
            print(f"\n=== [{series}] {label} ({dev} / {model} / {region}) ===", flush=True)
            stock = work / f"stock-{dev}-{model}-recovery.img"
            ver = stream_fus_image(model, region, "recovery.img", stock)
            out_img = work / f"grafted-{dev}-{model}-recovery.img"
            graft_recovery(stock, args.universal_img, out_img, args.avbtool, device=dev, model=model, avb=True, decrypt=True)
            tar_out = args.out_dir / f"TWRP-{label}-{dev}-{model}-AP-Odin.tar"
            pack_tar(out_img, "recovery.img", tar_out)
            print(f"  [OK] {tar_out.name} ({tar_out.stat().st_size / (1 << 20):.1f} MiB, base {ver.split('/')[0]})", flush=True)

        if args.series in ("all", "s25"):
            for series, dev, model, region, label, url, ref, sha in S25_TARGETS:
                print(f"\n=== [{series}] {label} ({dev} / {model} / {region}) ===", flush=True)
                twrp_vb = download_verified(url, work / f"official-{dev}.img", sha, referer=ref)
                stock_vb = work / f"stock-{dev}-{model}-vendor_boot.img"
                ver = stream_fus_image(model, region, "vendor_boot.img", stock_vb)
                for variant, dec in (("Decrypted", True), ("Encrypted", False)):
                    out_img = work / f"grafted-{dev}-{variant}-vendor_boot.img"
                    graft_vendor_boot(stock_vb, twrp_vb, out_img, args.avbtool, avb=True, decrypt=dec)
                    tar_out = args.out_dir / f"TWRP-{label}-{dev}-{model}-{variant}-AP-Odin.tar"
                    pack_tar(out_img, "vendor_boot.img", tar_out)
                    print(f"  [OK] {tar_out.name} ({tar_out.stat().st_size / (1 << 20):.1f} MiB, base {ver.split('/')[0]})", flush=True)

    # Write SHA256SUMS for all .tar files
    lines = []
    for p_tar in sorted(args.out_dir.glob("*.tar")):
        with p_tar.open("rb") as f:
            h = hashlib.file_digest(f, "sha256").hexdigest()
        lines.append(f"{h}  {p_tar.name}")
    (args.out_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n[DONE] Built {len(lines)} Odin TWRP packages.", flush=True)


if __name__ == "__main__":
    main()
