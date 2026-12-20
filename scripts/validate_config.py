#!/usr/bin/env python3
"""Static validator for Yucca-TWRP configuration, device metadata, overlays, and workflow."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
HEX40 = re.compile(r"^[0-9a-f]{40}$")
EXPECTED_DEVICES = {"universal", "dm1q", "dm2q", "dm3q", "e1q", "e2q", "e3q"}
ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def validate(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    devices_json = root / "devices.json"
    if not devices_json.is_file():
        return ["Missing devices.json"]
    cfg = json.loads(devices_json.read_text(encoding="utf-8"))
    if cfg.get("schema") != 1:
        errors.append(f"Unexpected schema: {cfg.get('schema')!r}")

    for name, c in cfg.get("common", {}).items():
        if not HEX40.match(c.get("commit", "")):
            errors.append(f"common.{name}: commit must be a 40-char SHA")
        if not c.get("repo", "").startswith("https://"):
            errors.append(f"common.{name}: repo must use https://")

    devs = cfg.get("devices", {})
    if set(devs.keys()) != EXPECTED_DEVICES:
        errors.append(f"Expected devices {sorted(EXPECTED_DEVICES)}, got {sorted(devs.keys())}")

    for dev, info in sorted(devs.items()):
        up = info.get("upstream", {})
        if not up.get("repo", "").startswith("https://"):
            errors.append(f"{dev}: upstream.repo must use https://")
        if not HEX40.match(up.get("commit", "")):
            errors.append(f"{dev}: upstream.commit must be a 40-char SHA")
        if info.get("partition") != "recovery":
            errors.append(f"{dev}: expected partition=recovery, got {info.get('partition')!r}")
        product_name = info.get("product_name", dev)
        if info.get("lunch_target") != f"twrp_{product_name}-eng":
            errors.append(f"{dev}: unexpected lunch_target {info.get('lunch_target')!r}")
        if "artifact_name" in info and not ARTIFACT_NAME_RE.match(str(info["artifact_name"])):
            errors.append(f"{dev}: invalid artifact_name {info['artifact_name']!r}")

        dev_meta_path = root / "devices" / dev / "device.json"
        if not dev_meta_path.is_file():
            errors.append(f"{dev}: missing devices/{dev}/device.json")
        else:
            dev_meta = json.loads(dev_meta_path.read_text(encoding="utf-8"))
            if dev_meta.get("device") != dev:
                errors.append(f"{dev}: device.json mismatch ({dev_meta.get('device')!r})")

        if info.get("derived_from"):
            if info["derived_from"] not in devs:
                errors.append(f"{dev}: derived_from unknown device {info['derived_from']!r}")
            overlay = root / "devices" / dev / "overlay"
            if not overlay.is_dir():
                errors.append(f"{dev}: derived device missing overlay directory")

    wf = root / ".github" / "workflows" / "build-twrp.yml"
    if not wf.is_file():
        errors.append("Missing .github/workflows/build-twrp.yml")
    else:
        text = wf.read_text(encoding="utf-8")
        for token in ("workflow_dispatch:", "scripts/select_devices.py", "scripts/prepare_tree.py",
                      "scripts/package_release.py", "scripts/validate_config.py"):
            if token not in text:
                errors.append(f"build-twrp.yml missing expected reference: {token}")
        # Ensure workflow_dispatch inputs count <= 10
        in_inputs = False
        input_names = []
        for line in text.splitlines():
            if re.match(r"^    inputs:\s*$", line):
                in_inputs = True
                continue
            if in_inputs:
                if re.match(r"^  \S", line) or re.match(r"^\S", line):
                    break
                m = re.match(r"^      ([A-Za-z0-9_-]+):\s*$", line)
                if m:
                    input_names.append(m.group(1))
        if not (1 <= len(input_names) <= 10):
            errors.append(f"build-twrp.yml has invalid workflow_dispatch input count: {len(input_names)}")

    return errors


def main():
    errs = validate(ROOT)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        raise SystemExit(1)
    print("OK: Yucca-TWRP configuration is valid.")


if __name__ == "__main__":
    main()
