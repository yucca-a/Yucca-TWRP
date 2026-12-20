"""Unit tests for Yucca-TWRP scaffolding scripts."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import package_release
import prepare_tree
import select_devices
import validate_config


class YuccaTwrpTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / "devices.json").read_text(encoding="utf-8"))

    def test_validate_config_passes(self):
        self.assertEqual(validate_config.validate(ROOT), [])

    def test_select_devices_expands_groups_and_guards_stock_url(self):
        self.assertEqual(select_devices.select_devices(self.config, "s23")[0], ["dm1q", "dm2q", "dm3q"])
        self.assertEqual(select_devices.select_devices(self.config, "s24")[0], ["e1q", "e2q", "e3q"])
        self.assertEqual(
            select_devices.select_devices(self.config, "all")[0],
            ["dm1q", "dm2q", "dm3q", "e1q", "e2q", "e3q"],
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


if __name__ == "__main__":
    unittest.main()
