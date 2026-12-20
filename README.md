# Yucca-TWRP

单仓维护的 Samsung 骁龙 TWRP 自动构建仓库，通过 GitHub Actions 统一产出镜像与 `SHA256SUMS`，供 `Yucca-ROM` / `Yucca-ROM-Core` 直接拉取注入。

- **默认推荐**：构建单一通用模板 **`universal`**（产出 `twrp-universal-qcom.img`）。`Yucca-ROM-Core` 在构建 ROM 时会解包目标机型的原厂 `recovery.img`，保留原厂 `kernel` / `dtb` / `recovery_dtbo` / `lib/modules` 与身份属性，仅嫁接通用 TWRP 用户态 ramdisk，一套模板即可适配 S23 / S24 / Fold6 等高通 `recovery` 分区机型。
- **可选单机型独立镜像**：仍保留 `dm1q`–`e3q`、`s23`、`s24` 目标，用于需要独立 Odin 刷机包（`.img.tar`）的场景。

> S25 系列（`pa1q` / `pa2q` / `pa3q`）由 TeamWin 官方持续维护（`dl.twrp.me`），无需在本仓库重复编译。

## 支持目标

| 目标 | 机型 | 平台 | 上游起点 | 产物 |
| --- | --- | --- | --- | --- |
| `universal` | 通用模板（S23 / S24 / Fold6） | Qualcomm | `TeamWin/android_device_samsung_e3q` + 通用 overlay | `twrp-universal-qcom.img` |
| `dm1q` | Galaxy S23 (SM-S9110/B/N) | SM8550 | `TeamWin/android_device_samsung_dm1q` | `twrp-dm1q.img` |
| `dm2q` | Galaxy S23+ (SM-S9160/B/N) | SM8550 | `TeamWin/android_device_samsung_dm2q` | `twrp-dm2q.img` |
| `dm3q` | Galaxy S23 Ultra (SM-S9180/B/N) | SM8550 | `TeamWin/android_device_samsung_dm3q` | `twrp-dm3q.img` |
| `e1q` | Galaxy S24 (SM-S9210/N/U1) | SM8650 | `Andy312432/android_device_samsung_sm8650_twrp` | `twrp-e1q.img` |
| `e2q` | Galaxy S24+ (SM-S9260/N/U1) | SM8650 | 由 `e1q` 模板派生（FUS 自动拉取原厂 recovery） | `twrp-e2q.img` |
| `e3q` | Galaxy S24 Ultra (SM-S9280/B/N) | SM8650 | `TeamWin/android_device_samsung_e3q` | `twrp-e3q.img` |

## Actions 使用方式

1. 进入 **Actions → Build TWRP** → **Run workflow**。
2. 选择 `target`（默认 `universal`；也可选 `s23`、`s24`、`all` 或单机型）。
3. `disable_crypto` 默认开启（适配解密 Data，免密码弹窗）。
4. 可选填写 `stock_recovery_url`（仅单机型），或使用 `refresh_stock_recovery`（`auto` 仅自动补齐 `e2q`）。
5. 勾选 `publish_release` 后，构建完成自动发布 `<artifact>.img`、`<artifact>.img.tar` 与合并后的 `SHA256SUMS`。

## 维护方式

- 所有上游仓库与 commit SHA 统一固定在 [`devices.json`](devices.json)。
- 通用模板覆盖文件位于 `devices/universal/overlay/`；各机型差异文件放在 `devices/<device>/overlay/`。
- 本地校验：

```bash
python3 scripts/validate_config.py
python3 -m unittest discover -s tests -v
```
