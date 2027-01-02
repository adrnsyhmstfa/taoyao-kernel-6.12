# Linux 6.12 LTS for Xiaomi 12 Lite (`taoyao`)

[![CI](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](COPYING)

Linux `6.12` (`android16-6.12` GKI LTS) kernel tree for **Xiaomi 12 Lite (`taoyao`, Snapdragon 778G / SM7325 / `yupik`)** running unmodified `LA.UM.9.14` (`msm-5.4`) vendor userspace on HyperOS/MIUI and AOSP distributions.

## Platform & Subsystem Matrix

| Subsystem | Components | Notes |
|---|---|---|
| **Compute & Memory** | `qcom-cpufreq-hw`, `qcom-dcvs`, `sched-cass`, `msm_ion_heaps`, `zram` | Kryo 670 (`4+3+1` Cortex-A55 / Cortex-A78), EPSS hardware cpufreq & LMh DCVS, `bus_dcvs` (`DDR`, `LLCC`, `L3`), EEVDF + CASS placement, `CONFIG_HZ_300=y`, IO-coherent MSM ION heaps |
| **Display & Graphics** | `msm_drm`, `mi_disp`, `msm_kgsl` | L9 DSC command-mode AMOLED (`60/120 Hz`), `/dev/mi_display/disp_feature` ABI, optical LHBM FOD & AOD, Adreno 642L (`LLCC_GPU` system cache, lazy DMA-FQ SMMU) |
| **Camera & Multimedia** | `camera`, `msm-vidc`, `frpc-adsprpc` | Spectra 570L ISP (`CSIPHY`, `IFE`, `ICP`, `JPEG`), Iris2 hardware V4L2 video codec, CDSP/ADSP FastRPC |
| **Storage & Filesystems** | `ufs-qcom`, `ufshcd-crypto-qti`, `f2fs`, `erofs`, `overlay` | UFS 2.2 QMP v4 PHY (`HS-G3`, WriteBooster), ICE v3.2 inline encryption (`wrappedkey_v0`), F2FS, EROFS (`LZ4`/`LZMA`/`DEFLATE`/`ZSTD`), FUSE passthrough |
| **Touch, FOD & Haptics** | `goodix_core`, `focaltech_touch`, `xiaomi_touch`, `goodix_fod`, `haptic` | Goodix GT9916 & FocalTech FT3680 SPI touch controllers, `xiaomi_touch` char/sysfs interface (`bump_sample_rate`), Goodix optical UDFPS, Awinic AW8622x/AW8624 LRA haptics |
| **Power & Type-C** | `qti_battery_charger`, `qti_pmic_glink`, `ucsi_qti_glink`, `dwc3-msm` | ADSP PMIC GLink transport, Xiaomi 67W USB-PD PPS + `SVID 0x2717` UVDM authentication (`batterysecret`), UCSI Type-C role/altmode control, `mi_thermal_interface` |
| **Audio & Sensors** | `machine_dlkm`, `bolero_cdc_dlkm`, `wcd937x_dlkm`, `tfa98xx_dlkm`, `us_prox_iio` | QGKI ALSA/compress offload ABI, WCD937x SoundWire codec, dual NXP TFA9874/TFA9873 SmartPA (`0x34`/`0x35`), Elliptic Labs ultrasound proximity |
| **Connectivity** | `ipam`, `rmnet_*`, `icnss2`, `wlan`, `btpower`, `nfc_i2c`, `tipc` | IPAv3 v4.11 (`rmnet_ctl`/`rmnet_shs`/`rmnet_offload`), WCN6750 (`qcacld-3.0`), Slimbus/HS-UART Bluetooth, NXP SN100U NFC/eSE, `CONFIG_TIPC=m` |

## `LA.UM.9.14` Vendor ABI Compatibility

Xiaomi 12 Lite ships a frozen `msm-5.4` vendor partition (`super` / `vendor` / `odm`). Rather than requiring binary patches to proprietary HALs, compatibility is maintained at the kernel boundary:

- **Memory Allocation & IOMMU (`drivers/staging/android/ion`, `drivers/iommu`)**: Retains `/dev/ion` and MSM heap IDs expected by `gralloc`, CamX, and Codec2 while preserving hardware `IOMMU_CACHE` coherency and `LLCC` system cache attributes.
- **Charging & Thermal Telemetry (`drivers/power/supply/qti_battery_charger.c`, `drivers/thermal`)**: Implements the `taoyao` PMIC GLink property map, USB-PD Unstructured VDM (`SVID 0x2717`) state machine for `/vendor/bin/batterysecret`, active E-marked cable `DR_Swap` handling, and `/sys/class/thermal/thermal_message` for `mi_thermald`. See [`Documentation/ABI/testing/sysfs-class-qcom-battery`](Documentation/ABI/testing/sysfs-class-qcom-battery).
- **PowerHAL Interconnect Bridge (`drivers/soc/qcom/dcvs/taoyao_perf_compat.c`)**: Exposes the `msm-5.4` `bw_hwmon` devfreq nodes (`soc:qcom,cpu-cpu-llcc-bw`, `soc:qcom,cpu-llcc-ddr-bw`) and legacy WALT sysctl knobs written by vendor `perfhal`, translating bandwidth and boost requests into Linux `6.12` `qcom-dcvs` votes and CPU PM-QoS constraints.
- **Dual-Layout IPAv3 & Audio FE Mapping (`techpack/dataipa`, `techpack/audio`)**: Supports both stock MIUI 13 (`ipam.uapi_stock=1`) and HyperOS / AOSP / ColorOS (`ipam.uapi_stock=0`) `/dev/ipa` ioctl layouts, as well as `lahaina-yupikidp-snd-card` front-end PCM numbering (`machine_dlkm.fe_num_stock`).
- **SDE DRM & Xiaomi Display Feature (`techpack/display`)**: Translates `msm-5.4` color-processing DRM properties and 32/64-bit `/dev/mi_display/disp_feature` ioctls (`LHBM`, DC dimming, AOD doze states). See [`Documentation/ABI/testing/sysfs-class-mi-display`](Documentation/ABI/testing/sysfs-class-mi-display).
- **Ashmem & Cgroup v1/v2 Coexistence**: Enables `CONFIG_ASHMEM=y` for legacy `libcutils` clients alongside `CONFIG_MEMCG_V1=y` / `CONFIG_CPUSETS_V1=y` required by vendor `cgroups.json` profiles.

## Hardening, Audit & Root Integration

- **Vendor Driver Audit (`R1–R13`)**: Ported safety and stability fixes across display, touch, audio, camera, GPU/KGSL, video, IPA, USB, WLAN, and SoC/bus drivers.
- **`redwood-6.18-modules` Hardening Backports**: Replaced display IRQ and KGSL VBO `BUG_ON()` traps with safe error returns, reordered display worker thread teardown after `drm_atomic_helper_shutdown()`, and switched `kgsl_open()` and SDE power paths to `pm_runtime_resume_and_get()`.
- **ColorOS 17 / Android 17 Readiness**: Early-boot SELinux and Zygote seccomp gates, `thp_anon=64K:madvise` in device tree bootargs, `CONFIG_TIPC=m`, and `CONFIG_NET_SCH_CAKE=y` / `TTL` / `HL` networking support.
- **Built-in Modules & Optional Root**: Built-in [`NoMount`](https://github.com/maxsteeel/nomount) v2.4.1 (`CONFIG_NOMOUNT=y`) and [`fgetpriority`](https://github.com/aerath-stuff/fgetpriority) (`CONFIG_FGETPRIORITY=y`), with CI support for [BakaSU](https://github.com/Baka-SU/BakaSU) or [MidoriSU](https://github.com/midori01/KernelSU) + inline SuSFS + Baseband Guard.
- **Stealth & Runtime Hygiene**: Restricted `/proc/version`, `/proc/config.gz`, and supercall access, with debug features disabled in `taoyao_defconfig`.

## Branches

- **`main`** *(default)* — Active `6.12.96` kernel branch.
- **`linux-6.12`** — Clean upstream mirror of [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12).

## Flashable Packages & Installation

Manual CI builds ([`build.yml`](.github/workflows/build.yml)) are triggered via **Actions → Run workflow** with target options:

- **`BakaSU`**: Integrated **BakaSU** + SuSFS inline hook + Baseband Guard.
- **`MidoriSU`**: Integrated **MidoriSU** + SuSFS inline hook + Baseband Guard.
- **`both-ksu`**: Builds both `BakaSU` and `MidoriSU` release archives in parallel.
- **`none`** / **`both`**: Clean kernel without KernelSU (for unrooted setups, Magisk, or APatch), or paired with `BakaSU`.

### Installation & Rollback

Flash the inner AnyKernel3 zip (extracted from the GitHub Actions artifact wrapper) via **OrangeFox**, **TWRP**, `adb sideload`, or a root kernel flasher. The transactional installer in [`anykernel/`](anykernel/) stages and repacks images in RAM before writing to flash:

1. Verifies hardware identity (`taoyao`), `kernel.release` (`6.12.*`), `Image` banner match, and slot consistency across `boot`, `vendor_boot`, and `dtbo`.
2. Creates a backup of current `boot`, `vendor_boot`, and `dtbo` partitions alongside a standalone rollback ZIP under `/sdcard/taoyao-6.12-backup/`.
3. Writes `vendor_boot`, `boot`, and `dtbo` with verification and automatic rollback on write failure.

## Building from Source

Toolchain revisions (`CLANG_VERSION`, `RUSTC_VERSION`) are pinned in [`build.config.constants`](build.config.constants). Host prerequisites: AOSP `clang`/`lld`, `rustc` (with `rust-src` library sources), `bindgen` (`0.69.5`), `pahole`, `dtc`, `fdtoverlay`, `kmod`, and `python3`.

```bash
export ARCH=arm64 LLVM=1 LLVM_IAS=1

make O=out rustavailable
make O=out taoyao_defconfig

# Run static Kconfig, Device Tree, and 5.4 UAPI ABI verification gates
python3 scripts/checks/cfgcheck.py arch/arm64/configs/taoyao_defconfig out/.config   --ignore CONFIG_RUST_INLINE_HELPERS
python3 scripts/checks/dtcheck.py --kernel .   --base arch/arm64/boot/dts/vendor/qcom/yupik-taoyao.dts   --overlay arch/arm64/boot/dts/vendor/qcom/taoyao-sm7325-overlay.dtso   --cpp clang
UAPICHECK_CC=clang python3 scripts/checks/uapicheck/uapicheck.py check   --tree . --config arch/arm64/configs/taoyao_defconfig

make O=out -j"$(nproc)" headers
make O=out -j"$(nproc)" Image modules dtbs
```

Primary build outputs:
- Kernel image (`boot`): `out/arch/arm64/boot/Image`
- Base SoC DTB (`vendor_boot`): `out/arch/arm64/boot/dts/vendor/qcom/yupik-taoyao.dtb`
- Board DTBO (`dtbo`): `out/arch/arm64/boot/dts/vendor/qcom/taoyao-sm7325-overlay.dtbo`
- First-stage `vendor_boot` module resolver: [`scripts/gen_vendor_boot_modules.py`](scripts/gen_vendor_boot_modules.py)

## Credits & References

- Upstream `6.12` base: [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12)
- SM7325 hardening references: [`suvojeet-sengupta/redwood-6.18-modules`](https://github.com/suvojeet-sengupta/redwood-6.18-modules)

## License

Released under the GNU General Public License v2.0 only (`GPL-2.0-only`). See [`COPYING`](COPYING) and [`MAINTAINERS`](MAINTAINERS).
