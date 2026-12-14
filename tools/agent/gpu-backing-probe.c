/* Bounded Vulkan DMA-BUF backing probe. Not part of the RustOS product image.
 * Usage: gpu-backing-probe AMD_RENDER_NODE [SOURCE_FD DESTINATION_FD]
 * Without the fd arguments this allocates two AMD GTT BOs on the given node.
 * External mode expects two exclusive, idle one-page DMA-BUFs owned by the
 * caller for the entire run. An fd number isn't cross-VM authority: the DVM
 * harness must pass actual exporter fds and arrange exclusion separately.
 */
#define _GNU_SOURCE
#include <amdgpu.h>
#include <amdgpu_drm.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/dma-buf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <vulkan/vulkan.h>
#include <xf86drm.h>

#define PROBE_BYTES 4096u
#define FENCE_WAIT_NS UINT64_C(3000000000)
#define HANDLE VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT

struct probe_buffer {
    int fd;
    uint32_t *cpu;
    VkBuffer gpu;
    VkDeviceMemory memory;
};

static _Noreturn void fail(const char *stage, long status)
{
    fprintf(stderr, "gpu-backing-probe: FAIL stage=%s status=%ld\n", stage, status);
    exit(EXIT_FAILURE);
}

static void check(const char *stage, VkResult result)
{
    if (result != VK_SUCCESS)
        fail(stage, result);
}

static bool has_extension(VkPhysicalDevice dev, const char *name)
{
    uint32_t count = 0;
    check("enumerate-extensions-count", vkEnumerateDeviceExtensionProperties(dev, NULL, &count, NULL));
    if (count == 0)
        return false;
    VkExtensionProperties *ext = calloc(count, sizeof(*ext));
    if (!ext)
        fail("extension-list", errno);
    check("enumerate-extensions", vkEnumerateDeviceExtensionProperties(dev, NULL, &count, ext));
    bool present = false;
    for (uint32_t i = 0; i < count; ++i)
        if (strcmp(ext[i].extensionName, name) == 0)
            present = true;
    free(ext);
    return present;
}

static VkPhysicalDevice select_device(VkInstance instance, dev_t node)
{
    uint32_t count = 0;
    check("enumerate-devices-count", vkEnumeratePhysicalDevices(instance, &count, NULL));
    if (count == 0)
        fail("no-vulkan-device", ENODEV);
    VkPhysicalDevice *devices = calloc(count, sizeof(*devices));
    if (!devices)
        fail("device-list", errno);
    check("enumerate-devices", vkEnumeratePhysicalDevices(instance, &count, devices));
    VkPhysicalDevice selected = VK_NULL_HANDLE;
    for (uint32_t i = 0; i < count; ++i) {
        if (!has_extension(devices[i], VK_EXT_PHYSICAL_DEVICE_DRM_EXTENSION_NAME))
            continue;
        VkPhysicalDeviceDrmPropertiesEXT drm = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRM_PROPERTIES_EXT,
        };
        VkPhysicalDeviceDriverProperties driver = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES,
            .pNext = &drm,
        };
        VkPhysicalDeviceProperties2 properties = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
            .pNext = &driver,
        };
        vkGetPhysicalDeviceProperties2(devices[i], &properties);
        if (!drm.hasRender || drm.renderMajor != major(node) || drm.renderMinor != minor(node))
            continue;
        if (driver.driverID != VK_DRIVER_ID_MESA_RADV || properties.properties.vendorID != 0x1002)
            fail("expected-radv", driver.driverID);
        if (selected != VK_NULL_HANDLE)
            fail("ambiguous-render-node", EINVAL);
        selected = devices[i];
        printf("gpu-backing-probe: device=%s vendor=%04x device_id=%04x drm=%u:%u driver=%s\n",
               properties.properties.deviceName, properties.properties.vendorID,
               properties.properties.deviceID, major(node), minor(node), driver.driverInfo);
    }
    free(devices);
    if (selected == VK_NULL_HANDLE)
        fail("no-vulkan-device-for-render-node", ENODEV);
    return selected;
}

static uint32_t queue_family(VkPhysicalDevice dev)
{
    uint32_t count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(dev, &count, NULL);
    VkQueueFamilyProperties *props = calloc(count, sizeof(*props));
    if (!props)
        fail("queue-families", errno);
    vkGetPhysicalDeviceQueueFamilyProperties(dev, &count, props);
    uint32_t family = UINT32_MAX;
    for (uint32_t i = 0; i < count; ++i)
        if (props[i].queueCount && (props[i].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
            family = i;
            break;
        }
    free(props);
    if (family == UINT32_MAX)
        fail("no-graphics-queue", ENODEV);
    return family;
}

static int allocate_gtt(amdgpu_device_handle device)
{
    struct amdgpu_bo_alloc_request request = {
        .alloc_size = PROBE_BYTES,
        .phys_alignment = PROBE_BYTES,
        .preferred_heap = AMDGPU_GEM_DOMAIN_GTT,
        .flags = AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED,
    };
    amdgpu_bo_handle bo;
    int error = amdgpu_bo_alloc(device, &request, &bo);
    if (error)
        fail("amdgpu-gtt-allocate", error);
    uint32_t fd;
    error = amdgpu_bo_export(bo, amdgpu_bo_handle_type_dma_buf_fd, &fd);
    if (error)
        fail("amdgpu-dmabuf-export", error);
    error = amdgpu_bo_free(bo);
    if (error)
        fail("amdgpu-gem-close", error);
    return (int)fd;
}

static int inherit_fd(const char *argument)
{
    char *end;
    errno = 0;
    long fd = strtol(argument, &end, 10);
    if (errno || *argument == '\0' || *end != '\0' || fd < 0 || fd > INT32_MAX)
        fail("bad-fd-argument", EINVAL);
    int duplicate = fcntl((int)fd, F_DUPFD_CLOEXEC, 0);
    if (duplicate < 0)
        fail("duplicate-inherited-dmabuf", errno);
    return duplicate;
}

static void sync_cpu(int fd, uint64_t flags)
{
    struct dma_buf_sync sync = { .flags = flags };
    // Even transient interruption is bounded; the runner also has an outer
    // deadline. No DMA-BUF sync error may be counted as visibility evidence.
    for (unsigned retry = 0; retry != 8; ++retry) {
        if (ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) == 0)
            return;
        if (errno != EINTR && errno != EAGAIN)
            break;
    }
    fail("dmabuf-cpu-sync", errno);
}

static void import_buffer(VkDevice dev, PFN_vkGetMemoryFdPropertiesKHR fd_properties,
                          struct probe_buffer *buf, VkBufferUsageFlags usage)
{
    VkExternalMemoryBufferCreateInfo external = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
        .handleTypes = HANDLE,
    };
    VkBufferCreateInfo create = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .pNext = &external,
        .size = PROBE_BYTES,
        .usage = usage,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    check("create-external-buffer", vkCreateBuffer(dev, &create, NULL, &buf->gpu));
    VkMemoryRequirements requirements;
    vkGetBufferMemoryRequirements(dev, buf->gpu, &requirements);
    if (requirements.size > PROBE_BYTES)
        fail("one-page-dmabuf-too-small", ENOSPC);
    VkMemoryFdPropertiesKHR properties = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR,
    };
    check("dmabuf-memory-types", fd_properties(dev, HANDLE, buf->fd, &properties));
    uint32_t types = properties.memoryTypeBits & requirements.memoryTypeBits;
    if (!types)
        fail("dmabuf-no-compatible-memory-type", ENODEV);
    int import_fd = fcntl(buf->fd, F_DUPFD_CLOEXEC, 0);
    if (import_fd < 0)
        fail("duplicate-vulkan-import-fd", errno);
    VkMemoryDedicatedAllocateInfo dedicated = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
        .buffer = buf->gpu,
    };
    VkImportMemoryFdInfoKHR import = {
        .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
        .pNext = &dedicated,
        .handleType = HANDLE,
        .fd = import_fd,
    };
    VkMemoryAllocateInfo allocate = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .pNext = &import,
        .allocationSize = PROBE_BYTES,
        .memoryTypeIndex = (uint32_t)__builtin_ctz(types),
    };
    // Vulkan takes the duplicate only on successful import. Keep the
    // original fd for the independent CPU mapping and DMA-BUF sync ioctls.
    VkResult result = vkAllocateMemory(dev, &allocate, NULL, &buf->memory);
    if (result != VK_SUCCESS)
        close(import_fd);
    check("import-dmabuf", result);
    check("bind-dmabuf", vkBindBufferMemory(dev, buf->gpu, buf->memory, 0));
    buf->cpu = mmap(NULL, PROBE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, buf->fd, 0);
    if (buf->cpu == MAP_FAILED)
        fail("dmabuf-cpu-mmap", errno);
}

static uint32_t pattern(uint32_t seed, uint32_t word)
{
    return seed ^ (word * UINT32_C(0x9e3779b1));
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 4) {
        fprintf(stderr, "usage: %s AMD_RENDER_NODE [SOURCE_FD DESTINATION_FD]\n", argv[0]);
        return EXIT_FAILURE;
    }
    int render = open(argv[1], O_RDWR | O_CLOEXEC);
    if (render < 0)
        fail("open-render-node", errno);
    struct stat node;
    if (fstat(render, &node) < 0)
        fail("stat-render-node", errno);
    if (!S_ISCHR(node.st_mode) || drmGetNodeTypeFromFd(render) != DRM_NODE_RENDER)
        fail("not-a-render-node", ENODEV);

    const VkApplicationInfo application = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .pApplicationName = "RustOS G0 backing probe",
        .apiVersion = VK_API_VERSION_1_2,
    };
    const VkInstanceCreateInfo instance_info = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &application,
    };
    VkInstance instance;
    check("create-instance", vkCreateInstance(&instance_info, NULL, &instance));
    VkPhysicalDevice physical = select_device(instance, node.st_rdev);
    const char *extensions[] = { VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME };
    for (size_t i = 0; i < sizeof(extensions) / sizeof(extensions[0]); ++i)
        if (!has_extension(physical, extensions[i]))
            fail(extensions[i], ENOTSUP);
    const VkBufferUsageFlags usage[] = { VK_BUFFER_USAGE_TRANSFER_SRC_BIT, VK_BUFFER_USAGE_TRANSFER_DST_BIT };
    for (size_t i = 0; i < 2; ++i) {
        VkPhysicalDeviceExternalBufferInfo query = {
            .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_BUFFER_INFO,
            .usage = usage[i], .handleType = HANDLE,
        };
        VkExternalBufferProperties props = { .sType = VK_STRUCTURE_TYPE_EXTERNAL_BUFFER_PROPERTIES };
        vkGetPhysicalDeviceExternalBufferProperties(physical, &query, &props);
        if (!(props.externalMemoryProperties.externalMemoryFeatures & VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT))
            fail("dma-buf-buffer-not-importable", ENOTSUP);
    }
    uint32_t family = queue_family(physical);
    float priority = 0.0f;
    const VkDeviceQueueCreateInfo queue_info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = family, .queueCount = 1, .pQueuePriorities = &priority,
    };
    const VkDeviceCreateInfo device_info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &queue_info,
        .enabledExtensionCount = 2, .ppEnabledExtensionNames = extensions,
    };
    VkDevice dev;
    check("create-device", vkCreateDevice(physical, &device_info, NULL, &dev));
    PFN_vkGetMemoryFdPropertiesKHR fd_properties =
        (PFN_vkGetMemoryFdPropertiesKHR)vkGetDeviceProcAddr(dev, "vkGetMemoryFdPropertiesKHR");
    if (!fd_properties)
        fail("no-dmabuf-property-entrypoint", ENOTSUP);

    struct probe_buffer buffers[2] = {0};
    amdgpu_device_handle allocator = NULL;
    if (argc == 2) {
        uint32_t major, minor;
        int error = amdgpu_device_initialize(render, &major, &minor, &allocator);
        if (error)
            fail("amdgpu-initialize", error);
    }
    struct stat identity[2];
    for (size_t i = 0; i < 2; ++i) {
        buffers[i].fd = argc == 2 ? allocate_gtt(allocator) : inherit_fd(argv[2 + i]);
        if (fstat(buffers[i].fd, &identity[i]) < 0)
            fail("dmabuf-identity", errno);
        off_t size = lseek(buffers[i].fd, 0, SEEK_END);
        if (size != PROBE_BYTES)
            fail("dmabuf-size", size < 0 ? errno : size);
    }
    if (identity[0].st_dev == identity[1].st_dev && identity[0].st_ino == identity[1].st_ino)
        fail("source-destination-alias", EINVAL);
    for (size_t i = 0; i < 2; ++i)
        import_buffer(dev, fd_properties, &buffers[i], usage[i]);

    const VkCommandPoolCreateInfo pool_info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = family,
    };
    VkCommandPool pool;
    check("create-command-pool", vkCreateCommandPool(dev, &pool_info, NULL, &pool));
    const VkCommandBufferAllocateInfo command_info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = pool, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1,
    };
    VkCommandBuffer cmd;
    check("allocate-command-buffer", vkAllocateCommandBuffers(dev, &command_info, &cmd));
    const VkCommandBufferBeginInfo begin = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
    check("begin-command-buffer", vkBeginCommandBuffer(cmd, &begin));
    const VkMemoryBarrier before = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_HOST_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
    };
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_HOST_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0,
                         1, &before, 0, NULL, 0, NULL);
    const VkBufferCopy region = { .size = PROBE_BYTES };
    vkCmdCopyBuffer(cmd, buffers[0].gpu, buffers[1].gpu, 1, &region);
    const VkMemoryBarrier after = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT,
    };
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0,
                         1, &after, 0, NULL, 0, NULL);
    check("end-command-buffer", vkEndCommandBuffer(cmd));
    const VkSubmitInfo submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1, .pCommandBuffers = &cmd,
    };
    const VkFenceCreateInfo fence_info = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    VkFence fence;
    check("create-fence", vkCreateFence(dev, &fence_info, NULL, &fence));
    VkQueue queue;
    vkGetDeviceQueue(dev, family, 0, &queue);
    for (uint32_t turn = 1; turn <= 2; ++turn) {
        uint32_t seed = UINT32_C(0xfb130e21) * turn;
        for (size_t b = 0; b < 2; ++b) {
            sync_cpu(buffers[b].fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
            for (uint32_t word = 0; word < PROBE_BYTES / sizeof(uint32_t); ++word) {
                uint32_t value = pattern(seed, word);
                buffers[b].cpu[word] = b == 0 ? value : ~value;
            }
            sync_cpu(buffers[b].fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
        }
        check("submit-copy", vkQueueSubmit(queue, 1, &submit, fence));
        check("exact-copy-fence", vkWaitForFences(dev, 1, &fence, VK_TRUE, FENCE_WAIT_NS));
        sync_cpu(buffers[1].fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        bool identical = true;
        for (uint32_t word = 0; word < PROBE_BYTES / sizeof(uint32_t); ++word)
            if (buffers[1].cpu[word] != pattern(seed, word)) {
                fprintf(stderr, "mismatch turn=%" PRIu32 " word=%" PRIu32 " got=%08" PRIx32 " expected=%08" PRIx32 "\n",
                        turn, word, buffers[1].cpu[word], pattern(seed, word));
                identical = false;
                break;
            }
        sync_cpu(buffers[1].fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        if (!identical)
            fail("gpu-dmabuf-content", EIO);
        printf("gpu-backing-probe: copy=%" PRIu32 " bytes=%u fence=signaled content=exact\n", turn, PROBE_BYTES);
        check("reset-copy-fence", vkResetFences(dev, 1, &fence));
    }
    vkDestroyFence(dev, fence, NULL);
    vkDestroyCommandPool(dev, pool, NULL);
    for (size_t i = 0; i < 2; ++i) {
        vkDestroyBuffer(dev, buffers[i].gpu, NULL);
        vkFreeMemory(dev, buffers[i].memory, NULL);
        if (munmap(buffers[i].cpu, PROBE_BYTES) < 0 || close(buffers[i].fd) < 0)
            fail("local-release", errno);
    }
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(instance, NULL);
    if (allocator) {
        int error = amdgpu_device_deinitialize(allocator);
        if (error)
            fail("close-amdgpu-allocator", error);
    }
    close(render);
    printf("gpu-backing-probe: PASS exporter=%s turns=2 local_release=done\n",
           argc == 2 ? "amdgpu-gtt" : "inherited-dmabuf");
    return EXIT_SUCCESS;
}
