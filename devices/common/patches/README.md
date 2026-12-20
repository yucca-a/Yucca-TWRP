# Shared TWRP Patches

Place shared `.patch` files for all S23/S24 TWRP trees in this directory.
`scripts/prepare_tree.py` applies `*.patch` in sorted order inside the prepared device tree (`git apply --whitespace=nowarn`).

Common uses:
- Backporting One UI 8.5 / 9 decryption stubs (`apexservice_stub`, `de_keyinstall`, `libicu_stub.so`) from `TeamWin/android_device_samsung_pa3q` when building with `disable_crypto=false`.
- Adjusting USB gadget / `fastbootd` / display brightness quirks across SM8550/SM8650.
