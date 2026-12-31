#!/usr/bin/env bash
# SPDX-License-Identifier: MIT

set -euo pipefail

config=${1:?usage: verify-kernel-config.sh PATH_TO_KERNEL_CONFIG}
test -f "$config" || {
    echo "rustos-linux-dvm: missing kernel configuration: $config" >&2
    exit 1
}

require_enabled() {
    grep -Eq "^${1}=(y|m)$" "$config" || {
        echo "rustos-linux-dvm: required kernel feature missing: $1" >&2
        exit 1
    }
}

require_builtin() {
    grep -qx "${1}=y" "$config" || {
        echo "rustos-linux-dvm: required kernel feature is not built in: $1" >&2
        exit 1
    }
}

require_module() {
    grep -qx "${1}=m" "$config" || {
        echo "rustos-linux-dvm: required kernel feature is not modular: $1" >&2
        exit 1
    }
}

require_disabled() {
    ! grep -Eq "^${1}=(y|m)$" "$config" || {
        echo "rustos-linux-dvm: forbidden kernel fallback enabled: $1" >&2
        exit 1
    }
}

# A fragment assignment alone is insufficient: compiler/objtool dependencies
# can resolve IBT away. Pin the resolved built-in kernel contract.
require_builtin CONFIG_CC_HAS_IBT
require_builtin CONFIG_X86_CET
require_builtin CONFIG_X86_KERNEL_IBT
require_enabled CONFIG_MODULES
require_enabled CONFIG_MODVERSIONS
require_enabled CONFIG_MODULE_SIG
require_enabled CONFIG_MODULE_SIG_FORCE
require_enabled CONFIG_MODULE_SIG_ALL
require_enabled CONFIG_MODULE_SIG_SHA256
require_enabled CONFIG_MODULE_SIG_KEY_TYPE_RSA
require_enabled CONFIG_RD_ZSTD
grep -qx 'CONFIG_MODULE_SIG_HASH="sha256"' "$config" || {
    echo "rustos-linux-dvm: module signature hash is not pinned to sha256" >&2
    exit 1
}
grep -qx 'CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"' "$config" || {
    echo "rustos-linux-dvm: module signing key path is not the image-private build key" >&2
    exit 1
}
require_enabled CONFIG_DEVTMPFS
require_enabled CONFIG_DEVTMPFS_MOUNT
require_builtin CONFIG_ACPI_TABLE_UPGRADE
require_enabled CONFIG_HIGH_RES_TIMERS
require_builtin CONFIG_IO_URING
require_enabled CONFIG_PREEMPT_DYNAMIC
grep -qx 'CONFIG_HZ_1000=y' "$config" || {
    echo "rustos-linux-dvm: 1 kHz scheduler timer is required" >&2
    exit 1
}
require_enabled CONFIG_PCI
require_enabled CONFIG_PCI_MSI
require_enabled CONFIG_UIO
require_disabled CONFIG_UIO_PCI_GENERIC
require_enabled CONFIG_VIRTIO_PCI
require_enabled CONFIG_VIRTIO_NET
# The KVM storage volume is virtio-blk and S12 loads no module for it.
require_builtin CONFIG_VIRTIO_PCI
require_builtin CONFIG_VIRTIO_BLK
require_enabled CONFIG_VIRTIO_CONSOLE
require_enabled CONFIG_VIRTIO_INPUT
# GPU pool NUMA steering (A0v pool window): resolved, not just requested.
require_builtin CONFIG_NUMA
require_builtin CONFIG_X86_64_ACPI_NUMA
require_builtin CONFIG_ACPI_NUMA
require_builtin CONFIG_NUMA_MEMBLKS
require_builtin CONFIG_MIGRATION
require_enabled CONFIG_MEMORY_HOTPLUG
require_enabled CONFIG_MEMORY_HOTREMOVE
require_enabled CONFIG_ZONE_DEVICE
require_enabled CONFIG_DMA_SHARED_BUFFER
require_enabled CONFIG_SYNC_FILE
require_enabled CONFIG_INPUT_UINPUT
# Assigned physical USB input reaches evdev through generic HID plus signed
# modular vendor HID extensions for real laptops/peripherals.
require_builtin CONFIG_HID
require_builtin CONFIG_HID_GENERIC
require_builtin CONFIG_USB_HID
require_builtin CONFIG_HID_MULTITOUCH
require_module CONFIG_HID_ASUS
require_module CONFIG_HID_ITE
require_module CONFIG_HID_LOGITECH
require_module CONFIG_HID_APPLE
require_module CONFIG_HID_MICROSOFT
require_module CONFIG_HID_CHERRY
require_module CONFIG_USB_XHCI_HCD
require_module CONFIG_USB_XHCI_PCI
for hid_vendor in \
    CONFIG_HID_A4TECH \
    CONFIG_HID_BELKIN \
    CONFIG_HID_CHICONY \
    CONFIG_HID_CYPRESS \
    CONFIG_HID_EZKEY \
    CONFIG_HID_KENSINGTON \
    CONFIG_HID_MONTEREY \
    CONFIG_HID_REDRAGON; do
    require_disabled "$hid_vendor"
done
# Bare-metal real-PC networking stays modular and signed.
require_module CONFIG_CFG80211
require_module CONFIG_MAC80211
require_module CONFIG_MT7925E
require_module CONFIG_MT7921E
require_module CONFIG_IWLWIFI
require_module CONFIG_RTW89
require_module CONFIG_R8169
require_module CONFIG_E1000E
require_module CONFIG_IGC
require_module CONFIG_USB_RTL8152
require_module CONFIG_USB_NET_CDCETHER
require_enabled CONFIG_DRM
require_enabled CONFIG_DRM_VIRTIO_GPU
require_module CONFIG_DRM_I915
require_module CONFIG_DRM_XE
require_module CONFIG_DRM_AMDGPU
require_enabled CONFIG_DRM_AMD_DC
require_enabled CONFIG_DRM_FBDEV_EMULATION
require_module CONFIG_BLK_DEV_SD
# Optical/ATAPI media is never an admitted storage namespace.
require_disabled CONFIG_BLK_DEV_SR
require_module CONFIG_ATA
require_module CONFIG_SATA_AHCI
require_module CONFIG_BLK_DEV_NVME
require_enabled CONFIG_VIRTIO_VSOCKETS
require_disabled CONFIG_UDMABUF
require_disabled CONFIG_DMABUF_MOVE_NOTIFY
require_disabled CONFIG_DMABUF_HEAPS
require_disabled CONFIG_DRM_AMDGPU_USERPTR
require_disabled CONFIG_VFIO
require_disabled CONFIG_IOMMUFD
require_disabled CONFIG_VIRTIO_IOMMU
require_disabled CONFIG_DRM_RADEON
require_disabled CONFIG_DRM_VGEM
require_disabled CONFIG_DRM_VKMS
require_disabled CONFIG_DRM_SIMPLEDRM
require_disabled CONFIG_FW_LOADER_USER_HELPER
for unused_family in \
    CONFIG_PCCARD \
    CONFIG_MD \
    CONFIG_SOUND \
    CONFIG_MEDIA_SUPPORT \
    CONFIG_I2C_HID \
    CONFIG_INPUT_KEYBOARD \
    CONFIG_INPUT_MOUSE \
    CONFIG_INPUT_JOYSTICK \
    CONFIG_INPUT_TABLET \
    CONFIG_INPUT_TOUCHSCREEN \
    CONFIG_EXT4_FS \
    CONFIG_NETWORK_FILESYSTEMS \
    CONFIG_NET_9P \
    CONFIG_SECURITY_SELINUX \
    CONFIG_KEXEC \
    CONFIG_HIBERNATION \
    CONFIG_SUSPEND; do
    require_disabled "$unused_family"
done
