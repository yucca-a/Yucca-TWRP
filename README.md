# Yucca-TWRP

单仓多机型的 Galaxy S23 / S24（骁龙）TWRP 自动构建与维护仓库，通过 GitHub Actions 统一产出刷机镜像与 `SHA256SUMS`，供 `Yucca-ROM` / `Yucca-ROM-Core` 直接拉取注入。

> S25 系列（`pa1q` / `pa2q` / `pa3q`）目前由 TeamWin 官方持续维护（`dl.twrp.me`），无需在本仓库重复编译。

## 支持机型

| 代号 | 机型 | 平台 | 上游起点 | 状态 |
| --- | --- | --- | --- | --- |
| `dm1q` | Galaxy S23 (SM-S9110/B/N) | SM8550 | `TeamWin/android_device_samsung_dm1q` | 固定提交 |
| `dm2q` | Galaxy S23+ (SM-S9160/B/N) | SM8550 | `TeamWin/android_device_samsung_dm2q` | 固定提交 |
| `dm3q` | Galaxy S23 Ultra (SM-S9180/B/N) | SM8550 | `TeamWin/android_device_samsung_dm3q` | 固定提交 |
| `e1q` | Galaxy S24 (SM-S9210/N/U1) | SM8650 | `Andy312432/android_device_samsung_sm8650_twrp` | 固定提交 |
| `e2q` | Galaxy S24+ (SM-S9260/N/U1) | SM8650 | 由 `e1q` 模板派生 | 需提供 `stock_recovery_url` 或 `prebuilt/` |
| `e3q` | Galaxy S24 Ultra (SM-S9280/B/N) | SM8650 | `TeamWin/android_device_samsung_e3q` | 固定提交 |

## Actions 使用方式

1. 进入 **Actions → Build TWRP** → **Run workflow**。
2. 选择 `target`（单机型、`s23`、`s24` 或 `all`）。
3. `disable_crypto` 默认开启（适配解密 Data，免密码弹窗）；如后续需加密 Data 兼容，可关闭并配合 `devices/common/patches/`。
4. 可选填写 `stock_recovery_url`（仅单机型，支持原厂 `recovery.img` 或 `AP_*.tar[.md5]`），用于自动刷新 `prebuilt` 内核 / DTB / DTBO 与 recovery 模块。
5. 勾选 `publish_release` 后，构建完成自动发布 `twrp-<device>.img`、`twrp-<device>.img.tar` 与合并后的 `SHA256SUMS`。

## 维护方式

- 所有上游仓库与 commit SHA 统一固定在 [`devices.json`](devices.json)。
- 各机型差异化文件放在 `devices/<device>/overlay/`，元数据放在 `devices/<device>/device.json`。
- 通用补丁放在 `devices/common/patches/`。
- 本地校验：

```bash
python3 scripts/validate_config.py
python3 -m unittest discover -s tests -v
```
