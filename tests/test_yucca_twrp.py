"""Unit tests for Yucca-TWRP scaffolding scripts."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import fetch_stock_recovery
import package_release
import prepare_tree
import refresh_prebuilt
import select_devices
import validate_config


def _pack_newc_cpio(items: list[tuple[str, bytes, int]]) -> bytes:
    out = bytearray()
    for name, data, mode in [*items, ("TRAILER!!!", b"", 0)]:
        name_b = name.encode("utf-8") + b"\x00"
        fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_b), 0]
        out.extend(b"070701" + b"".join(f"{v:08x}".encode() for v in fields) + name_b)
        out.extend(bytes(-len(out) % 4))
        out.extend(data)
        out.extend(bytes(-len(out) % 4))
    return bytes(out)


class YuccaTwrpTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / "devices.json").read_text(encoding="utf-8"))

    def test_validate_config_passes(self):
        self.assertEqual(validate_config.validate(ROOT), [])

    def test_select_devices_expands_groups_and_guards_stock_url(self):
        self.assertEqual(select_devices.select_devices(self.config, "universal")[0], ["universal"])
        self.assertEqual(select_devices.select_devices(self.config, "s23")[0], ["dm1q", "dm2q", "dm3q"])
        self.assertEqual(select_devices.select_devices(self.config, "s24")[0], ["e1q", "e2q", "e3q"])
        self.assertEqual(
            select_devices.select_devices(self.config, "all")[0],
            ["dm1q", "dm2q", "dm3q", "e1q", "e2q", "e3q", "universal"],
        )
        devs, tag = select_devices.select_devices(
            self.config, "e2q", stock_url="https://example.com/recovery.img", tag="twrp-test-1"
        )
        self.assertEqual(devs, ["e2q"])
        self.assertEqual(tag, "twrp-test-1")
        with self.assertRaisesRegex(ValueError, "single-device"):
            select_devices.select_devices(self.config, "s24", stock_url="https://example.com/recovery.img")
        with self.assertRaisesRegex(ValueError, "https://"):
            select_devices.select_devices(self.config, "dm3q", stock_url="http://example.com/recovery.img")

    def test_prepare_tree_disables_crypto_and_adapts_e2q(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            twrp_root = t / "twrp-src"
            tree_dir = twrp_root / self.config["devices"]["e2q"]["upstream"]["target_path"]
            (tree_dir / "prebuilt").mkdir(parents=True)
            (tree_dir / "prebuilt" / "Image").write_bytes(b"fake-kernel")
            (tree_dir / "twrp_e1q.mk").write_text("PRODUCT_DEVICE := e1q\nPRODUCT_MODEL := SM-S9210\n")
            (tree_dir / "BoardConfig.mk").write_text(
                "TARGET_DEVICE := e1q\nTW_INCLUDE_CRYPTO := true\nTW_INCLUDE_CRYPTO_FBE := true\n"
            )

            # Without overlay prebuilt or stock_prebuilt, e2q must fail closed
            with self.assertRaisesRegex(ValueError, "requires stock prebuilt"):
                prepare_tree.prepare_tree(
                    self.config, "e2q", twrp_root, ROOT / "devices",
                    disable_crypto=True, skip_clone=True,
                )

            # With an overlay prebuilt kernel inside a temp devices dir, e2q succeeds
            fake_devices = t / "devices"
            e2q_ov = fake_devices / "e2q" / "overlay"
            (e2q_ov / "prebuilt").mkdir(parents=True)
            (e2q_ov / "prebuilt" / "Image").write_bytes(b"e2q-kernel")
            (e2q_ov / "twrp_e2q.mk").write_text("PRODUCT_DEVICE := e2q\nPRODUCT_MODEL := SM-S9260\n")

            prepare_tree.prepare_tree(
                self.config, "e2q", twrp_root, fake_devices,
                disable_crypto=True, skip_clone=True,
            )
            self.assertFalse((tree_dir / "twrp_e1q.mk").exists())
            self.assertTrue((tree_dir / "twrp_e2q.mk").is_file())
            self.assertIn("SM-S9260", (tree_dir / "twrp_e2q.mk").read_text())
            bc = (tree_dir / "BoardConfig.mk").read_text()
            self.assertIn("TARGET_DEVICE := e2q", bc)
            self.assertIn("TW_INCLUDE_CRYPTO := false", bc)
            self.assertIn("TW_INCLUDE_CRYPTO_FBE := false", bc)
            self.assertEqual((tree_dir / "prebuilt" / "Image").read_bytes(), b"e2q-kernel")

    def test_package_release_creates_img_tar_and_sha256sums(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = t / "recovery.img"
            payload = b"ANDROID!" + b"\x55" * 4096
            rec.write_bytes(payload)
            img_out, tar_out, sums_out = package_release.package_device("dm3q", rec, t / "out")
            self.assertEqual(img_out.name, "twrp-dm3q.img")
            self.assertEqual(tar_out.name, "twrp-dm3q.img.tar")
            with tarfile.open(tar_out, "r:") as tar:
                member = tar.getmember("recovery.img")
                self.assertEqual(member.size, len(payload))
            expected_sha = hashlib.sha256(payload).hexdigest()
            sums = sums_out.read_text(encoding="utf-8")
            self.assertIn(f"{expected_sha}  twrp-dm3q.img", sums)
            self.assertIn("twrp-dm3q.img.tar", sums)

            u_img, u_tar, u_sums = package_release.package_device(
                "universal", rec, t / "out-u", artifact_name="twrp-universal-qcom"
            )
            self.assertEqual(u_img.name, "twrp-universal-qcom.img")
            self.assertEqual(u_tar.name, "twrp-universal-qcom.img.tar")
            self.assertIn(f"{expected_sha}  twrp-universal-qcom.img", u_sums.read_text(encoding="utf-8"))

    def test_prepare_tree_universal_applies_overlay_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            twrp_root = t / "twrp-src"
            tree_dir = twrp_root / self.config["devices"]["universal"]["upstream"]["target_path"]
            tree_dir.mkdir(parents=True)
            (tree_dir / "BoardConfig.mk").write_text("TW_INCLUDE_CRYPTO := true\n", encoding="utf-8")
            (tree_dir / "system.prop").write_text("ro.display.series=Samsung S24 Ultra\n", encoding="utf-8")

            prepare_tree.prepare_tree(
                self.config, "universal", twrp_root, ROOT / "devices",
                disable_crypto=True, skip_clone=True,
            )
            prop = (tree_dir / "system.prop").read_text(encoding="utf-8")
            self.assertIn("ro.display.series=Samsung Galaxy", prop)
            self.assertNotIn("ro.board.platform=", prop)
            self.assertNotIn("ro.product.board=", prop)
            flags = (tree_dir / "recovery/root/system/etc/twrp.flags").read_text(encoding="utf-8")
            self.assertIn('display="Odm Image"', flags)
            fstab = (tree_dir / "recovery/root/system/etc/recovery.fstab").read_text(encoding="utf-8")
            self.assertNotIn("check,,quota", fstab)
            self.assertIn("vendor\t\t\t\t\t\t/vendor\t\tf2fs", fstab)
            self.assertIn("TW_INCLUDE_CRYPTO := false", (tree_dir / "BoardConfig.mk").read_text(encoding="utf-8"))

    def test_merge_checksums_preserves_existing_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            stage = t / "stage"
            stage.mkdir()
            old_sha = "a" * 64
            stale_sha = "b" * 64
            prev = t / "prev-SHA256SUMS"
            prev.write_text(
                f"{old_sha}  twrp-dm1q.img\n{stale_sha}  twrp-e3q.img\n",
                encoding="utf-8",
            )
            e3q_payload = b"ANDROID!" + b"\x77" * 512
            (stage / "twrp-e3q.img").write_bytes(e3q_payload)
            out = package_release.write_checksums(stage, existing_sums=prev)
            merged = out.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                merged,
                [
                    f"{old_sha}  twrp-dm1q.img",
                    f"{hashlib.sha256(e3q_payload).hexdigest()}  twrp-e3q.img",
                ],
            )

    def test_refresh_prebuilt_updates_kernel_dtb_dtbo_and_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dt = t / "device/samsung/e2q"
            (dt / "prebuilt").mkdir(parents=True)
            (dt / "prebuilt/Image").write_bytes(b"OLD-KERNEL")
            (dt / "prebuilt/dtb.img").write_bytes(b"OLD-DTB")
            mods_dir = dt / "recovery/root/lib/modules"
            mods_dir.mkdir(parents=True)
            (mods_dir / "stale.ko").write_bytes(b"STALE")

            stock_rec = t / "recovery.img"
            stock_rec.write_bytes(b"ANDROID!" + b"\x00" * 1024)

            ramdisk_cpio = _pack_newc_cpio([
                ("lib/modules/touch.ko", b"NEW-TOUCH-KO", 0o100644),
                ("lib/modules/modules.load", b"touch.ko\n", 0o100644),
                ("init", b"INIT", 0o100755),
            ])

            def fake_run(cmd, check=False, **kwargs):
                out_dir = Path(cmd[cmd.index("--out") + 1])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "kernel").write_bytes(b"NEW-KERNEL")
                (out_dir / "dtb").write_bytes(b"NEW-DTB")
                (out_dir / "recovery_dtbo").write_bytes(b"NEW-DTBO")
                (out_dir / "ramdisk").write_bytes(ramdisk_cpio)
                return subprocess.CompletedProcess(cmd, 0)

            with (
                patch.object(refresh_prebuilt, "_find_unpack_bootimg", return_value=["unpack_bootimg"]),
                patch.object(refresh_prebuilt.subprocess, "run", side_effect=fake_run),
            ):
                updated = refresh_prebuilt.refresh_prebuilt(stock_rec, dt)

            self.assertEqual(updated["kernel"], "Image")
            self.assertEqual(updated["dtb"], "dtb.img")
            self.assertEqual(updated["dtbo"], "dtbo")
            self.assertEqual(updated["modules"], "2")
            self.assertEqual((dt / "prebuilt/Image").read_bytes(), b"NEW-KERNEL")
            self.assertEqual((dt / "prebuilt/dtb.img").read_bytes(), b"NEW-DTB")
            self.assertEqual((dt / "prebuilt/dtbo").read_bytes(), b"NEW-DTBO")
            self.assertFalse((mods_dir / "stale.ko").exists())
            self.assertEqual((mods_dir / "touch.ko").read_bytes(), b"NEW-TOUCH-KO")
            self.assertEqual((mods_dir / "modules.load").read_bytes(), b"touch.ko\n")

    def test_fetch_stock_recovery_streams_early_stop_before_super(self):
        recovery_raw = b"ANDROID!" + (b"S9260_RECOVERY_" * 2048)
        recovery_lz4 = subprocess.check_output(["lz4", "-q", "-1", "-c"], input=recovery_raw)
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
            for name, data in [
                ("boot.img", b"BOOT" * 512),
                ("recovery.img.lz4", recovery_lz4),
                ("super.img.lz4", os.urandom(4 << 20)),
            ]:
                ti = tarfile.TarInfo(name=name)
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
            zf.writestr("AP_S9260_OS16.tar.md5", tar_buf.getvalue())
        zbytes = zbuf.getvalue()

        bytes_read = 0

        def read_plain(start: int, end: int):
            nonlocal bytes_read
            bytes_read += end - start + 1
            return zbytes[start:end + 1], len(zbytes)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "recovery.img"
            fetch_stock_recovery.extract_recovery_from_zip_stream(
                read_plain, len(zbytes), out, chunk_bytes=64 << 10
            )
            self.assertEqual(out.read_bytes(), recovery_raw)
        self.assertLess(bytes_read, len(zbytes) // 2)

    def test_bifrost_auth_override_wires_modern_inform_xml(self):
        class DummySession:
            pass

        class DummySL:
            FusSession = DummySession
            EP_NONCE = "nonce"
            EP_INIT = "init"
            URL_BASE = "https://example.invalid/"
            _build_inform_xml = None

        fetch_stock_recovery._use_bifrost_auth(DummySL)
        xml = DummySL._build_inform_xml("S9260ZCS6DZK2/S9260CHC6DZK2/S9260ZCS6DZK1/S9260ZCS6DZK2", "SM-S9260", "CHC", "0123456789abcdef")
        text = xml.decode("utf-8")
        self.assertIn("CLIENT_LANGUAGE", text)
        self.assertIn("LOGIC_CHECK", text)
        self.assertIn("SM-S9260", text)
        self.assertIs(DummySession._auth_header, fetch_stock_recovery._bifrost_auth_header)
        self.assertIs(DummySession._post, fetch_stock_recovery._bifrost_post)


if __name__ == "__main__":
    unittest.main()
