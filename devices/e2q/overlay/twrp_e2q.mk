#
# Copyright (C) 2026 Yucca-TWRP
# SPDX-License-Identifier: GPL-3.0-only
#

# Inherit from those products. Most specific first.
$(call inherit-product, $(SRC_TARGET_DIR)/product/core_64_bit.mk)
$(call inherit-product, $(SRC_TARGET_DIR)/product/full_base_telephony.mk)

# Inherit some common TWRP stuff.
$(call inherit-product, vendor/twrp/config/common.mk)

# Inherit from e2q device
$(call inherit-product, device/samsung/e2q/device.mk)

PRODUCT_DEVICE := e2q
PRODUCT_NAME := twrp_e2q
PRODUCT_BRAND := samsung
PRODUCT_MODEL := SM-S9260
PRODUCT_MANUFACTURER := samsung

PRODUCT_GMS_CLIENTID_BASE := android-samsung-ss
