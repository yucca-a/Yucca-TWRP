# e2q (Galaxy S24+ Snapdragon) Derivation Notes

`e2q` is derived from the pinned `e1q` SM8650 tree (`Andy312432/android_device_samsung_sm8650_twrp`):

1. `scripts/prepare_tree.py` renames `twrp_e1q.mk` -> `twrp_e2q.mk`, replaces `e1q` -> `e2q` / `SM-S921` -> `SM-S926` in makefiles/props, and applies `devices/e2q/overlay/`.
2. **Prebuilt kernel/DTB/DTBO MUST come from `e2q` stock firmware**:
   - Either pass `stock_recovery_url` in the `Build TWRP` workflow (supports `recovery.img` or `AP_*.tar[.md5]`),
   - Or drop extracted `Image`/`zImage`, `dtb.img`/`dtb`, and `dtbo` into `devices/e2q/overlay/prebuilt/`.
3. Verify touch/display resolution (`e2q` is 1440x3120 QHD+ vs `e1q` 1080x2340 FHD+) on first boot and tune `TW_THEME` / brightness sysfs nodes in `BoardConfig.mk` if needed.
