# Radeon 780M: native Linux and RustOS GLES transport matrix

Run the same EGL/GBM GLES2 probe with both renderers. The comparison is
radeonsi on the Linux host versus the RustOS guest's virgl userspace, Linux
driver domain, and virglrenderer on the same hardware. It measures the
product paths, not a same-driver OS-only comparison or physical scanout FPS.

```sh
mkdir -p build/gpu-matrix
cc -D_GNU_SOURCE -O2 apps/virtgpuprobe/virtgpu_probe.c -ldl -o build/gpu-matrix/probe
__EGL_VENDOR_LIBRARY_FILENAMES=/usr/share/glvnd/egl_vendor.d/50_mesa.json \
  build/gpu-matrix/probe --linux-baseline /dev/dri/renderD128 > build/gpu-matrix/linux-1.log
cargo xtask build
KVM_RUSTOS_MEMORY_MIB=6144 KVM_DVM_MEMORY_MIB=2048 cargo xtask kvm-smoke \
  --rustos-vcpus 8 --mesa-virgl-probe --timeout 65 --no-build
cp build/kvm/rustos-debugcon.log build/gpu-matrix/rustos-1.log
python tools/agent/gpu-matrix-report.py --linux build/gpu-matrix/linux-1.log \
  --rustos build/gpu-matrix/rustos-1.log
```

Select the native Radeon render node for the host run, not the NVIDIA node on
a dual-GPU machine. Confirm both renderer strings. Save three independent
logs per cohort and retain the signed control images before changing the
kernel. The reporter accepts multiple logs after each flag and an optional
`--before` RustOS cohort. It rejects incomplete matrices, wrong renderers,
wrong counts and duplicate timer rows. New logs export the measured maximum
separately from p99. A cohort reports the worst per-run maximum only when
every run recorded it; older or mixed cohorts show max as unavailable.

## Workloads and verification

- Sizes: 64², 512² and 1024² RGBA8 (16 KiB, 1 MiB and 4 MiB).
- Clear, CPU texture upload (`glTexSubImage2D`), GPU texture copy
  (`glCopyTexSubImage2D`) and synchronous read (`glReadPixels`).
  Every row has 12 warmups and 100 samples; the separately recorded API
  return and wall-to-completion use monotonic time. Clear/upload/copy time
  includes `glFinish`; read is synchronous. The copy source is already
  initialized and quiesced before the timer.
- Color data alternates on every iteration. Readback checks sampled texels
  and the first/last timed frames receive full byte checks; verification is
  outside the timed window. Warmups and GL completion are the same in both
  cohorts. The Linux path rejects software and virgl renderers.
- Earlier shader and 4 MiB readPixels tests run unchanged on the same
  context and now also report native results. Their workload and timer
  boundaries are separate from the matrix.

## Results: 2026-12-18

Radeon 780M, Arch Linux 7.3.8 / native Mesa 26.3.2; RustOS via virgl with
bundled Mesa 26.1.2, virglrenderer 1.3.0 and Linux DVM 6.12.94. Patched Cloud
Hypervisor/KVM with RustOS 8 vCPU / 6144 MiB and DVM 2048 MiB. Native Linux
three runs, RustOS six controls and six candidates (including three
alternating control/candidate pairs). Each table value is the median of
per-run quantiles, not a quantile computed over merged runs. Times are ms.

| 1024² RGBA8 | Linux p50 | RustOS control p50 | RustOS final p50 | Linux p99 | RustOS control p99 | RustOS final p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Clear | 0.082 | 0.275 | 0.280 | 0.108 | 0.474 | 0.397 |
| CPU upload | 0.156 | 1.130 | 1.149 | 0.212 | 1.788 | 2.044 |
| Texture copy | 0.120 | 0.217 | 0.219 | 0.194 | 0.466 | 0.959 |
| Read | 0.331 | 1.622 | 1.413 | 0.535 | 3.658 | 2.293 |

The kernel now overlaps up to four COPY-only readback requests after the
existing GPU fence. It never waits for extra slot credit while holding
responses and settles all issued tickets on error. Fenced exact copyback,
delta-preserving fallback and per-file operation ownership remain unchanged.
The 4 MiB read improved 13% in median p50 and 37% in median p99 across all
runs; in the alternating subset p50 was 1.782 -> 1.417 and p95 2.944 -> 1.917
ms. These are not upper latency bounds. Other operations were not improved
consistently, and the 64² clear / 1024² copy p99 rose. A file-local scratch
retention variant did not reproducibly improve uploads and was removed.
Next investigation: split the RustOS upload between CPU shadow copies,
shared-channel publication and virtio driver transfer/fence before changing
the upload protocol.

`build/gpu-matrix/` contains the original logs, alternating logs, the
rejected variant and generated summaries. Final testing includes all twelve
pixel-checked KVM matrix runs (six control and six final), raw render-node
fence/mapping/multi-chunk checks embedded in those boots, 25 compat tests, 15
GPU transport tests and 5 xtask probe-validation tests. No physical scanout
or full PR formal seal was run for this benchmark.

## Results: 2026-12-19 maximum-aware replay

Three independent native Radeon runs and three matched signed RustOS runs
per arm completed with 100 verified samples for each operation and size.
The two RustOS images had identical Mesa files, early system, application
ELF, and EFI; their only runnable artifact difference was the kernel. The
candidate shared one scratch high-water mark across upload and fenced
readback, collapsed per-object staging to one path, and kept snapshots for
preserving readback. It did not change the wire format or fence authority.

Median per-boot p99 and worst observed maximum, both in milliseconds:

| 1024² RGBA8 | Native Linux p99 / max | RustOS reference | RustOS candidate |
| --- | ---: | ---: | ---: |
| Clear | 0.139 / 0.207 | 0.484 / 3.671 | 0.437 / 2.054 |
| CPU upload | 0.249 / 0.306 | 3.496 / 10.013 | 1.426 / 7.028 |
| Texture copy | 0.158 / 0.281 | 0.328 / 0.506 | 0.282 / 1.038 |
| Synchronous read | 0.388 / 0.670 | 4.668 / 7.212 | 2.540 / 3.432 |

The 4 MiB upload and read tails improved in this cohort, but copy's maximum
increased, and the 512² upload maximum rose from 1.935 to 2.618 ms. The
first read pair also worsened before the three-run aggregate improved.
Consequently the candidate was not promoted. These are API-to-completion
intervals through the product virgl path, not scanout or a same-driver
OS-only comparison. The already committed rendering path's static cost
inventory was reconciled independently; that source check is not
performance evidence for this candidate.
