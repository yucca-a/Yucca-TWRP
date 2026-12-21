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
        "S25", "pa1q", "SM-S9310", "TGY", "S25",
        "https://dl.twrp.me/pa1q/twrp-3.7.1_12-3-pa1q.img",
        "https://dl.twrp.me/pa1q/twrp-3.7.1_12-3-pa1q.img.html",
        "b1438284e6a63df974f3ad1aed2622b6f465cb2c9208fb8f8f01d2bd3679594f",
    ),
    (
        "S25", "pa2q", "SM-S9360", "TGY", "S25Plus",
        "https://dl.twrp.me/pa2q/twrp-3.7.1_12-3-pa2q.img",
        "https://dl.twrp.me/pa2q/twrp-3.7.1_12-3-pa2q.img.html",
        "dfdf9d55650d4fa6d9700101c1041ba105a29b1173c8af78464d2181054c78e3",
    ),
    (
        "S25", "pa3q", "SM-S9380", "TGY", "S25Ultra",
        "https://dl.twrp.me/pa3q/twrp-3.7.1_12-3-pa3q.img",
        "https://dl.twrp.me/pa3q/twrp-3.7.1_12-3-pa3q.img.html",
        "99fd467e78152455fc2dd10a3f48939d1eadcc96f5a5476c3b46964db142d0be",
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


SYSTEM_ENTRY = re.compile(
    rb"(?P<prefix>[ \t]*(?P<src>[^#\s]+)[ \t]+(?P<point>/(?:system|product|system_ext|vendor|odm|vendor_dlkm|system_dlkm))[ \t]+)"
    rb"(?P<fs>ext4|erofs|f2fs)(?P<gap>[ \t]+)(?P<options>\S+)(?P<tail>[ \t]+)"
    rb"(?P<flags>[^\s#]+)(?P<comment>[ \t]*(?:#[^\r\n]*)?)"
)

STANDALONE_VENDOR_BOOT_FSTAB_FORMATS = {
    "system": "",
    "product": "",
    "system_ext": "",
    "vendor": "",
    "odm": "",
    "vendor_dlkm": "",
    "system_dlkm": "",
}


def _complete_system_fstab(data: bytes, preferred: dict[str, str]) -> bytes:
    """Keep each set of logical fs_mgr alternatives consecutive (erofs + ext4 + f2fs)."""
    lines = data.split(b"\n")
    groups: dict = {}
    for index, line in enumerate(lines):
        entry = SYSTEM_ENTRY.fullmatch(line.removesuffix(b"\r"))
        if not entry:
            continue
        point_name = entry["point"][1:].decode()
        if point_name not in preferred:
            continue
        flags = set(entry["flags"].split(b","))
        if b"logical" in flags:
            scope = flags & {b"first_stage_mount", b"latemount", b"slotselect",
                             b"slotselect_other", b"recoveryonly"}
            key = entry["src"], entry["point"], frozenset(scope)
            groups.setdefault(key, []).append((index, entry))

    for (_, point, _), items in groups.items():
        template = items[0][1]
        first = items[0][0]
        carriage = b"\r" if lines[first].endswith(b"\r") else b""
        target = preferred.get(point[1:].decode(), "").encode()
        candidates = []
        present = set()
        for index, entry in items:
            fs = entry["fs"]
            line = entry[0]
            modes = entry["options"].split(b",")
            if fs == target or (fs == b"erofs" and (b"rw" in modes or b"ro" not in modes)):
                mode = b"ro" if fs == b"erofs" else b"rw"
                options = b",".join([mode, *(o for o in modes if o not in (b"ro", b"rw"))])
                line = line[:entry.start("options")] + options + line[entry.end("options"):]
            candidates.append((fs, line))
            present.add(fs)
            lines[index] = None
        for fs in (b"ext4", b"erofs", b"f2fs"):
            if fs in present:
                continue
            mode = b"rw" if fs == target and fs != b"erofs" else b"ro"
            options = [o for o in template["options"].split(b",") if o in
                       (b"nodev", b"nosuid", b"noexec", b"noatime", b"nodiratime", b"relatime",
                        b"sync", b"dirsync")]
            if fs != b"erofs" and b"discard" in template["options"].split(b","):
                options.append(b"discard")
            flags = [f for f in template["flags"].split(b",") if f not in
                     (b"checkpoint=fs", b"ext_meta_csum", b"fscompress", b"atgc", b"formattable")]
            line = (template["prefix"] + fs + template["gap"] + b",".join([mode, *options])
                    + template["tail"] + b",".join(flags))
            candidates.append((fs, line))
        if target:
            candidates.sort(key=lambda item: item[0] != target)
        lines[first] = (carriage + b"\n").join(line for _, line in candidates) + carriage
    return b"\n".join(line for line in lines if line is not None)


def _patch_fstab(data: bytes, *, avb: bool = False, decrypt: bool = False, writable: dict[str, str] | None = None) -> bytes:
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
    data = re.sub(rb"(?m)^([ \t]*[^#\s]+[ \t]+)(\S+)([ \t]+\S+[ \t]+)(\S+)([ \t]+)([^\s#]+)", _line, data)
    return _complete_system_fstab(data, writable) if writable is not None else data


def _is_identity_prop(key: bytes) -> bool:
    return (
        (key.startswith(b"ro.product.") and key.rsplit(b".", 1)[1] in _IDENTITY_PRODUCT_SUFFIXES)
        or key.endswith(b".build.fingerprint")
        or key.startswith(b"ro.virtual_ab.")
        or key in _IDENTITY_PROP_KEYS
    )


YUCCA_VERSION_LABEL = b"YuccaOS \xc2\xb7 3.7.1_12"


def _brand_twrp_splash_xml(data: bytes) -> bytes:
    """Inject YuccaOS splash branding (white Yucca + cyan OS) and clean version string."""
    out = data
    if b'name="font_brand"' not in out and b"</resources>" in out:
        font_tag = b'\t\t<font name="font_brand" filename="RobotoCondensed-Regular.ttf" size="172"/>\n'
        out = out.replace(b"</resources>", font_tag + b"</resources>", 1)
    if b"<text>Yucca</text>" not in out and b'resource="splashteamwin"' in out:
        brand_block = (
            b'\t\t\t<text color="#FFFFFF">\n'
            b'\t\t\t\t<font resource="font_brand"/>\n'
            b'\t\t\t\t<placement x="655" y="1180" placement="1"/>\n'
            b'\t\t\t\t<text>Yucca</text>\n'
            b'\t\t\t</text>\n\n'
            b'\t\t\t<text color="#0090CA">\n'
            b'\t\t\t\t<font resource="font_brand"/>\n'
            b'\t\t\t\t<placement x="660" y="1180" placement="0"/>\n'
            b'\t\t\t\t<text>OS</text>\n'
            b'\t\t\t</text>\n\n'
            b'\t\t\t<image>\n'
            b'\t\t\t\t<image resource="splashteamwin"/>'
        )
        out = out.replace(b'\t\t\t<image>\n\t\t\t\t<image resource="splashteamwin"/>', brand_block, 1)
    out = out.replace(b"Recovery Project %tw_version%", b"Recovery Project 3.7.1_12 \xc2\xb7 YuccaOS")
    out = out.replace(b"%tw_version%", YUCCA_VERSION_LABEL)
    return out


def _brand_twrp_ui_xml(data: bytes) -> bytes:
    """Replace upstream maintainer version string in TWRP header bar with YuccaOS."""
    return data.replace(b"<text>%tw_version%</text>", b"<text>" + YUCCA_VERSION_LABEL + b"</text>")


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

        zh_cn_data = None
        en_orig_entry = None
        for idx, (name, fields, data) in enumerate(records):
            if (fields[1] >> 12) == 8 and name in _TARGET_PROP_FILES:
                lines = [ln for ln in data.splitlines() if not _is_identity_prop(ln.partition(b"=")[0])]
                records[idx] = (name, fields, b"\n".join([*lines, *(k + b"=" + v for k, v in values.items())]) + b"\n")
            elif (avb or decrypt) and (fields[1] >> 12) == 8 and (Path(name).name == "recovery.fstab" or Path(name).name.startswith("fstab.")):
                records[idx] = (name, fields, _patch_fstab(data, avb=avb, decrypt=decrypt))
            elif (fields[1] >> 12) == 8 and name == "twres/splash.xml":
                records[idx] = (name, fields, _brand_twrp_splash_xml(data))
            elif (fields[1] >> 12) == 8 and name == "twres/ui.xml":
                records[idx] = (name, fields, _brand_twrp_ui_xml(data))
            elif (fields[1] >> 12) == 8 and name == "twres/languages/zh_CN.xml":
                zh_cn_data = data
            elif (fields[1] >> 12) == 8 and name == "twres/languages/en.xml":
                en_orig_entry = (idx, fields, data)

        if zh_cn_data is not None and en_orig_entry is not None:
            en_idx, en_fields, en_data = en_orig_entry
            records[en_idx] = ("twres/languages/en.xml", en_fields, zh_cn_data)
            if not any(r[0] == "twres/languages/en_US.xml" for r in records):
                next_ino = max((f[0] for _, f, _ in records), default=0) + 1
                en_us_fields = list(en_fields)
                en_us_fields[0] = next_ino
                records.append(("twres/languages/en_US.xml", en_us_fields, en_data))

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
        print(f"  [VB] stock fragments: {[(t, n, p.stat().st_size) for t, n, p in s_frags]}", flush=True)
        print(f"  [VB] twrp  fragments: {[(t, n, p.stat().st_size) for t, n, p in t_frags]}", flush=True)
        t_rec = [p for t, _, p in t_frags if t in {"2", "recovery"}]
        if not t_rec:
            t_rec = [p for t, _, p in t_frags if t not in {"1", "platform"}]
        twrp_rec_path = t_rec[0] if t_rec else (twrp_dir / "vendor_ramdisk")

        plat_records = list(_cpio_entries(_read_cpio_bytes(plat_path)))
        trailer = plat_records[-1]
        patched = []
        for name, fields, data in plat_records[:-1]:
            if Path(name).name.startswith("fstab.") and (fields[1] >> 12) == 8:
                data = _patch_fstab(
                    data, avb=avb, decrypt=decrypt, writable=STANDALONE_VENDOR_BOOT_FSTAB_FORMATS
                )
            patched.append((name, fields, data))
        patched.append(trailer)
        plat_data = _cpio_pack(patched)
        _write_cpio_bytes(plat_data, plat_path, "lz4")

        twrp_rec_raw = twrp_rec_path.read_bytes()
        # Recompress TWRP recovery ramdisk with lz4 -l -12 (HC) first; if total vendor_boot
        # payload still exceeds Qualcomm S25 ABL's 64 MiB load buffer, fall back to gzip -9
        # on the recovery fragment (Android GKI kernel supports mixed lz4+gzip initramfs).
        twrp_rec_cpio = _read_cpio_bytes(twrp_rec_path)
        twrp_rec_hc = subprocess.check_output(["lz4", "-l", "-12", "-c"], input=twrp_rec_cpio)
        twrp_rec_bytes = twrp_rec_hc if len(twrp_rec_hc) < len(twrp_rec_raw) else twrp_rec_raw
        rec_path.write_bytes(twrp_rec_bytes)

        cand = work / "vendor_boot.img"
        subprocess.run(["mkbootimg", *stock_args, "--vendor_boot", str(cand)], check=True)
        abl_limit = (64 << 20) - 65536
        if cand.stat().st_size >= abl_limit:
            twrp_rec_gz = gzip.compress(twrp_rec_cpio, compresslevel=9)
            print(
                f"  [VB] lz4 payload {cand.stat().st_size / (1 << 20):.2f} MiB >= 64 MiB ABL limit; "
                f"recompressing recovery ramdisk with gzip -9 ({len(twrp_rec_bytes)} -> {len(twrp_rec_gz)} bytes)",
                flush=True,
            )
            twrp_rec_bytes = twrp_rec_gz
            rec_path.write_bytes(twrp_rec_bytes)
            subprocess.run(["mkbootimg", *stock_args, "--vendor_boot", str(cand)], check=True)
        print(f"  [VB] repacked payload size: {cand.stat().st_size} bytes ({cand.stat().st_size / (1 << 20):.2f} MiB)", flush=True)
        if cand.stat().st_size >= abl_limit:
            raise ValueError(
                f"Repacked vendor_boot payload ({cand.stat().st_size} bytes) exceeds 64 MiB ABL load limit"
            )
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


def graft_vendor_boot_magiskboot(
    stock_vb: Path,
    twrp_vb: Path,
    out_img: Path,
    magiskboot: str,
    *,
    avb: bool = True,
    decrypt: bool = True,
) -> None:
    """Graft TeamWin's recovery.cpio into stock S25 vendor_boot.img using magiskboot.

    Keeps 100% stock S25 platform ramdisk (matching boot.img kernel ABI, patching only
    fstab.* via magiskboot cpio identically to Yucca-ROM), stock DTB, stock bootconfig,
    and pure LZ4 compression via magiskboot repack. Trims unused non-EN/ZH TWRP
    language XMLs if needed to keep payload under Qualcomm S25 ABL's 64 MiB limit.
    """
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        stock_dir = root / "stock"
        twrp_dir = root / "twrp"
        stock_dir.mkdir()
        twrp_dir.mkdir()

        for label, img, folder in (("stock", stock_vb, stock_dir), ("twrp", twrp_vb, twrp_dir)):
            code = subprocess.run([magiskboot, "unpack", str(img.resolve())], cwd=folder).returncode
            if code not in (0, 3):
                raise ValueError(f"magiskboot unpack failed ({code}) for {label} {img.name}")

        stock_plat = stock_dir / "vendor_ramdisk" / "ramdisk.cpio"
        stock_rec = stock_dir / "vendor_ramdisk" / "recovery.cpio"
        twrp_rec = twrp_dir / "vendor_ramdisk" / "recovery.cpio"
        if not (stock_plat.is_file() and stock_rec.is_file() and twrp_rec.is_file()):
            raise ValueError(
                f"Expected vendor_ramdisk/ramdisk.cpio + recovery.cpio; "
                f"stock={[str(p.relative_to(stock_dir)) for p in stock_dir.rglob('*.cpio')]}, "
                f"twrp={[str(p.relative_to(twrp_dir)) for p in twrp_dir.rglob('*.cpio')]}"
            )

        # 1. Patch stock platform fstab.* in-place (identical to Yucca-ROM builder/boot.py)
        plat_records = list(_cpio_entries(stock_plat.read_bytes()))
        plat_updates = []
        for name, fields, data in plat_records[:-1]:
            if (fields[1] >> 12) == 8 and Path(name).name.startswith("fstab."):
                patched = _patch_fstab(
                    data, avb=avb, decrypt=decrypt, writable=STANDALONE_VENDOR_BOOT_FSTAB_FORMATS
                )
                if patched != data:
                    item = stock_dir / f"pfstab-{len(plat_updates)}"
                    item.write_bytes(patched)
                    mode = fields[1] & 0o7777
                    plat_updates.append(f"add {mode:o} {name} {item.name}")
                    print(f"  [MB] patched stock platform {name} (mode={mode:o})", flush=True)
        if plat_updates:
            subprocess.run([magiskboot, "cpio", str(stock_plat), *plat_updates], cwd=stock_dir, check=True)

        # 2. Prepare TeamWin recovery.cpio: patch recovery.fstab, apply YuccaOS branding
        #    (default Simplified Chinese, YuccaOS header & splash), and trim unused AOSP
        #    res/images/* PNGs (~4.3 MiB incompressible; TWRP uses twres/images/) +
        #    non-EN/ZH language XMLs so pure-LZ4 vendor_boot payload stays ~59.6 MiB (< 61.5 MiB).
        shutil.copyfile(twrp_rec, stock_rec)
        rec_records = list(_cpio_entries(stock_rec.read_bytes()))
        rec_updates = []
        keep_langs = {"en.xml", "zh_CN.xml", "zh_TW.xml"}
        trimmed_count = 0
        zh_cn_bytes = None
        en_orig_bytes = None
        en_mode = 0o644
        has_en_us = any(r[0] == "twres/languages/en_US.xml" for r in rec_records[:-1])
        for name, fields, data in rec_records[:-1]:
            base = Path(name).name
            if (fields[1] >> 12) == 8 and (base == "recovery.fstab" or base.startswith("fstab.")):
                patched = _patch_fstab(data, avb=avb, decrypt=decrypt)
                if patched != data:
                    item = stock_dir / f"rfstab-{len(rec_updates)}"
                    item.write_bytes(patched)
                    mode = fields[1] & 0o7777
                    rec_updates.append(f"add {mode:o} {name} {item.name}")
                    print(f"  [MB] patched twrp recovery {name} (mode={mode:o})", flush=True)
            elif (fields[1] >> 12) == 8 and name == "twres/splash.xml":
                patched = _brand_twrp_splash_xml(data)
                if patched != data:
                    item = stock_dir / "yucca-splash.xml"
                    item.write_bytes(patched)
                    mode = fields[1] & 0o7777
                    rec_updates.append(f"add {mode:o} {name} {item.name}")
                    print("  [MB] branded twres/splash.xml -> YuccaOS", flush=True)
            elif (fields[1] >> 12) == 8 and name == "twres/ui.xml":
                patched = _brand_twrp_ui_xml(data)
                if patched != data:
                    item = stock_dir / "yucca-ui.xml"
                    item.write_bytes(patched)
                    mode = fields[1] & 0o7777
                    rec_updates.append(f"add {mode:o} {name} {item.name}")
                    print("  [MB] branded twres/ui.xml -> YuccaOS header", flush=True)
            elif (fields[1] >> 12) == 8 and name == "twres/languages/zh_CN.xml":
                zh_cn_bytes = data
            elif (fields[1] >> 12) == 8 and name == "twres/languages/en.xml":
                en_orig_bytes = data
                en_mode = fields[1] & 0o7777
            elif (fields[1] >> 12) == 8 and (
                name.startswith("res/images/")
                or name in ("ramdisk-files.sha256sum", "ramdisk-files.txt")
                or ("/languages/" in name and base.endswith(".xml") and base not in keep_langs)
            ):
                rec_updates.append(f"rm {name}")
                trimmed_count += 1
        if zh_cn_bytes is not None and en_orig_bytes is not None:
            zh_item = stock_dir / "lang-default-zh_CN.xml"
            zh_item.write_bytes(zh_cn_bytes)
            rec_updates.append(f"add {en_mode:o} twres/languages/en.xml {zh_item.name}")
            if not has_en_us:
                en_item = stock_dir / "lang-en_US.xml"
                en_item.write_bytes(en_orig_bytes)
                rec_updates.append(f"add {en_mode:o} twres/languages/en_US.xml {en_item.name}")
            print("  [MB] set default TWRP language -> zh_CN (kept en_US.xml)", flush=True)
        if rec_updates:
            subprocess.run([magiskboot, "cpio", str(stock_rec), *rec_updates], cwd=stock_dir, check=True)
            print(f"  [MB] updated twrp recovery.cpio (trimmed {trimmed_count} unused AOSP PNGs/lang XMLs)", flush=True)

        # 3. Repack stock vendor_boot.img in-place with magiskboot (pure LZ4, exact stock header/dtb/bootconfig)
        repacked = stock_dir / "patched.img"
        subprocess.run([magiskboot, "repack", str(stock_vb.resolve()), str(repacked)], cwd=stock_dir, check=True)
        # Measure actual payload size via unpack_bootimg
        chk_dir = root / "chk"
        info = subprocess.check_output(["unpack_bootimg", "--boot_img", str(repacked), "--out", str(chk_dir)], text=True)
        ram_sz = sum(p.stat().st_size for p in chk_dir.glob("vendor_ramdisk*"))
        dtb_sz = (chk_dir / "dtb").stat().st_size if (chk_dir / "dtb").is_file() else 0
        payload_est = ram_sz + dtb_sz + 8192
        print(
            f"  [MB] repacked={repacked.stat().st_size} B, payload~={payload_est / (1 << 20):.2f} MiB "
            f"(ramdisks={ram_sz / (1 << 20):.2f} MiB, dtb={dtb_sz / (1 << 20):.2f} MiB)",
            flush=True,
        )
        if repacked.stat().st_size > stock_vb.stat().st_size:
            raise ValueError(f"Repacked vendor_boot ({repacked.stat().st_size}) exceeds stock size ({stock_vb.stat().st_size})")
        shutil.copyfile(repacked, out_img)


def stream_fus_image(model: str, region: str, target_name: str, out_path: Path) -> str:
    """Stream-extract a single image (recovery.img or vendor_boot.img) from Samsung FUS AP tar."""
    ver = fetch_stock_recovery._latest_fus_version(model, region)
    fetch_stock_recovery.fetch_from_fus(model, region, out_path, member_name=target_name)
    return ver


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
    p.add_argument("--magiskboot", default="magiskboot")
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--series", default="all", choices=("all", "s23", "s24", "s25", "fold6"))
    p.add_argument("--target", default="", help="Optional single target key (e.g. dm1q, e2q, q6q-chc, q6q-eux, pa3q)")
    p.add_argument("--diagnose-s25", action="store_true", help="Dump detailed header/AVB/ramdisk diff for pa3q")
    args = p.parse_args()

    if args.diagnose_s25:
        series, dev, model, region, label, url, ref, sha = S25_TARGETS[2]
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            twrp_vb = download_verified(url, work / "official-pa3q.img", sha, referer=ref)
            d = work / "unp"
            subprocess.check_output(["unpack_bootimg", "--boot_img", str(twrp_vb), "--out", str(d)])
            rec_cpio = _read_cpio_bytes(d / "vendor_ramdisk01")
            recs = list(_cpio_entries(rec_cpio))
            print(f"Total recovery.cpio entries: {len(recs)}, uncompressed={len(rec_cpio)/(1<<20):.2f} MiB", flush=True)
            by_dir: dict[str, int] = {}
            for name, fields, data in recs[:-1]:
                top = "/".join(name.split("/")[:2]) if "/" in name else name
                by_dir[top] = by_dir.get(top, 0) + len(data)
            print("=== BY TOP DIR ===", flush=True)
            for k, v in sorted(by_dir.items(), key=lambda x: -x[1])[:25]:
                print(f"  {v/(1<<20):6.2f} MiB  {k}", flush=True)
            print("=== TOP 35 LARGEST FILES ===", flush=True)
            for name, fields, data in sorted(recs[:-1], key=lambda r: -len(r[2]))[:35]:
                print(f"  {len(data)/(1<<20):6.2f} MiB  {name}", flush=True)
        return

    target_filter = args.target.strip().lower()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        for series, dev, model, region, label in RECOVERY_TARGETS:
            tkey = f"{dev}-{region.lower()}" if dev == "q6q" else dev
            if target_filter:
                if target_filter != tkey:
                    continue
            elif args.series != "all" and series.lower() != args.series:
                continue
            print(f"\n=== [{series}] {label} ({dev} / {model} / {region}) ===", flush=True)
            stock = work / f"stock-{dev}-{model}-recovery.img"
            ver = stream_fus_image(model, region, "recovery.img", stock)
            out_img = work / f"grafted-{dev}-{model}-recovery.img"
            graft_recovery(stock, args.universal_img, out_img, args.avbtool, device=dev, model=model, avb=True, decrypt=True)
            tar_out = args.out_dir / f"TWRP-{label}-{dev}-{model}-AP-Odin.tar"
            pack_tar(out_img, "recovery.img", tar_out)
            print(f"  [OK] {tar_out.name} ({tar_out.stat().st_size / (1 << 20):.1f} MiB, base {ver.split('/')[0]})", flush=True)

        if target_filter or args.series in ("all", "s25"):
            for series, dev, model, region, label, url, ref, sha in S25_TARGETS:
                if target_filter and target_filter != dev:
                    continue
                print(f"\n=== [{series}] {label} ({dev} / {model} / {region}) [magiskboot graft] ===", flush=True)
                twrp_vb = download_verified(url, work / f"official-{dev}.img", sha, referer=ref)
                stock_vb = work / f"stock-{dev}-{model}-vendor_boot.img"
                ver = stream_fus_image(model, region, "vendor_boot.img", stock_vb)
                for variant, dec in (("Decrypted", True), ("Encrypted", False)):
                    out_img = work / f"grafted-{dev}-{variant}-vendor_boot.img"
                    graft_vendor_boot_magiskboot(
                        stock_vb, twrp_vb, out_img, args.magiskboot, avb=True, decrypt=dec
                    )
                    tar_out = args.out_dir / f"TWRP-{label}-{dev}-{model}-{variant}-AP-Odin.tar"
                    pack_tar(out_img, "vendor_boot.img", tar_out)
                    print(f"  [OK] {tar_out.name} ({tar_out.stat().st_size / (1 << 20):.1f} MiB, base {ver.split('/')[0]} + magiskboot)", flush=True)

    # Write SHA256SUMS for all .tar files
    lines = []
    for p_tar in sorted(args.out_dir.glob("*.tar")):
        with p_tar.open("rb") as f:
            h = hashlib.file_digest(f, "sha256").hexdigest()
        lines.append(f"{h}  {p_tar.name}")
    if not lines:
        raise SystemExit(f"No matching targets for series={args.series!r} target={args.target!r}")
    (args.out_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n[DONE] Built {len(lines)} Odin TWRP packages.", flush=True)


if __name__ == "__main__":
    main()
