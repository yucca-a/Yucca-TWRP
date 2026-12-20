#!/usr/bin/env python3
"""Expand a target (all/s23/s24/codename) into a GitHub Actions matrix from devices.json."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re


def select_devices(config: dict, target: str, stock_url: str = "", tag: str = "") -> tuple[list[str], str]:
    devices = config["devices"]
    if target == "all":
        selected = sorted(devices.keys())
    elif target in ("s23", "s24"):
        selected = sorted(d for d, info in devices.items() if info["series"] == target)
    elif target in devices:
        selected = [target]
    else:
        raise ValueError(f"Unknown target: {target!r}")

    stock_url = stock_url.strip()
    if stock_url:
        if not stock_url.startswith("https://"):
            raise ValueError("stock_recovery_url must use https://")
        if len(selected) != 1:
            raise ValueError("stock_recovery_url is only supported for single-device builds")

    if tag:
        tag = tag.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", tag):
            raise ValueError(f"Invalid release tag: {tag!r}")
    else:
        tag = datetime.now(timezone.utc).strftime("twrp-%Y%m%d")

    return selected, tag


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=Path("devices.json"))
    p.add_argument("--target", required=True)
    p.add_argument("--stock-url", default="")
    p.add_argument("--tag", default="")
    args = p.parse_args()

    config = json.loads(args.config.read_text(encoding="utf-8"))
    selected, tag = select_devices(config, args.target, args.stock_url, args.tag)
    output_path = os.environ.get("GITHUB_OUTPUT")
    lines = [f"devices={json.dumps(selected)}", f"tag={tag}"]
    if output_path:
        with open(output_path, "a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
    else:
        print("\n".join(lines))


if __name__ == "__main__":
    main()
