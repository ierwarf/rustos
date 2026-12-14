# SPDX-License-Identifier: GPL-2.0-only

obj-m += rustos_dvm_ivshmem_uio.o
obj-m += rustos_dvm_gpu_rpc_uio.o
obj-m += rustos_dvm_gpu_share.o

# The pool simulator is a TEST IMAGE module: it stands in for amdgpu so the
# pool-window lifecycle can run without a GPU. Production images never set
# this (Buildroot BR2_PACKAGE_RUSTOS_DVM_DISPLAY_GPU_POOL_SIM, rejected by
# scripts/verify-config.sh unless RUSTOS_DVM_GPU_POOL_SIM=1).
ifeq ($(RUSTOS_GPU_POOL_SIM),1)
obj-m += rustos_gpu_pool_sim.o
endif
