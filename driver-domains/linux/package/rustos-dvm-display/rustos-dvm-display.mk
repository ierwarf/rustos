# SPDX-License-Identifier: MIT

RUSTOS_DVM_DISPLAY_VERSION = 21
RUSTOS_DVM_DISPLAY_SITE = $(BR2_EXTERNAL_RUSTOS_LINUX_DVM_PATH)/package/rustos-dvm-display/src
RUSTOS_DVM_DISPLAY_SITE_METHOD = local
RUSTOS_DVM_DISPLAY_LICENSE = MIT
RUSTOS_DVM_DISPLAY_DEPENDENCIES = host-pkgconf libdrm libegl libgbm libgles

# Test images only: the simulator module and the worker's simulator ioctls.
ifeq ($(BR2_PACKAGE_RUSTOS_DVM_DISPLAY_GPU_POOL_SIM),y)
RUSTOS_DVM_DISPLAY_MODULE_MAKE_OPTS = RUSTOS_GPU_POOL_SIM=1
RUSTOS_DVM_DISPLAY_GPU_RPC_DEFINES = -DRUSTOS_DVM_GPU_POOL_SIM=1
endif

define RUSTOS_DVM_DISPLAY_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -I$(STAGING_DIR)/usr/include/libdrm -std=c11 -Wall -Wextra -Werror \
		$(@D)/rustos-dvm-display.c $(@D)/rustos-dvm-gpu-runtime.c \
		-o $(@D)/rustos-dvm-display -pthread -lEGL -lGLESv2 -lgbm -ldrm
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -I$(STAGING_DIR)/usr/include/libdrm -std=c11 -Wall -Wextra -Werror \
		$(@D)/rustos-dvm-gpu-probe.c -o $(@D)/rustos-dvm-gpu-probe \
		-lEGL -lGLESv2 -lgbm -ldrm
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -I$(STAGING_DIR)/usr/include/libdrm -std=c11 -Wall -Wextra -Werror \
		$(@D)/rustos-dvm-app-backing.c -o $(@D)/rustos-dvm-app-backing \
		-lEGL -lGLESv2 -lgbm -ldrm
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -I$(STAGING_DIR)/usr/include/libdrm -std=c11 -Wall -Wextra -Werror \
		$(@D)/rustos-dvm-virtgpu-selftest.c -o $(@D)/rustos-dvm-virtgpu-selftest -ldrm
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -I$(STAGING_DIR)/usr/include/libdrm -std=c11 -Wall -Wextra -Werror \
		$(RUSTOS_DVM_DISPLAY_GPU_RPC_DEFINES) \
		$(@D)/rustos-dvm-gpu-rpc.c -o $(@D)/rustos-dvm-gpu-rpc -pthread -ldrm
endef

define RUSTOS_DVM_DISPLAY_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/rustos-dvm-display \
		$(TARGET_DIR)/usr/libexec/rustos-dvm-display
	$(INSTALL) -D -m 0755 $(@D)/rustos-dvm-gpu-probe \
		$(TARGET_DIR)/usr/libexec/rustos-dvm-gpu-probe
	$(INSTALL) -D -m 0755 $(@D)/rustos-dvm-app-backing \
		$(TARGET_DIR)/usr/libexec/rustos-dvm-app-backing
	$(INSTALL) -D -m 0755 $(@D)/rustos-dvm-virtgpu-selftest \
		$(TARGET_DIR)/usr/libexec/rustos-dvm-virtgpu-selftest
	$(INSTALL) -D -m 0755 $(@D)/rustos-dvm-gpu-rpc \
		$(TARGET_DIR)/usr/libexec/rustos-dvm-gpu-rpc
endef

$(eval $(kernel-module))
$(eval $(generic-package))
