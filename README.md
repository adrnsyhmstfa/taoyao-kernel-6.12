# taoyao-kernel-6.12 (ColorOS 17)

[![CI](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml/badge.svg?branch=cos17-6.12)](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](COPYING)

Linux `6.12.96` LTS (`android16-6.12`) kernel for **Xiaomi 12 Lite (`taoyao` / SM7325)** — **ColorOS 17** port.

> [!NOTE]
> The `cos17-6.12` branch is experimental and has not yet been live-verified on device.

## Branches

- **`cos17-6.12`** *(default)* — ColorOS 17 adaptation.
- **`linux-6.12`** — Clean upstream mirror of [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12).

## Summary of Changes

- **ColorOS 17 / Android 17:** Early-boot SELinux and Zygote seccomp gates.
- **Root & Protection:** [BakaSU](https://github.com/Baka-SU/BakaSU) + SuSFS v2.4.0 inline hooks + Baseband Guard + built-in [NoMount](https://github.com/maxsteeel/nomount) v2.3.1 + [fgetpriority](https://github.com/aerath-stuff/fgetpriority).
- **Stealth & Hardening:** Restricted `/proc/version`, `/proc/config.gz`, and supercall access, with debug options disabled in `taoyao_defconfig`.
- **Networking & Installer:** `CAKE` / `TTL` / `HL` support and ColorOS 17 + Hybrid OrangeFox R12.9 detection in [`anykernel/`](anykernel/).

## Build & Flashing

- **Manual CI:** Trigger **Build Kernel (taoyao 6.12 ColorOS 17)** ([`build.yml`](.github/workflows/build.yml)) via **Actions → Run workflow** (`BakaSU-Full`, `none`, or `both`).
- **Flashing:** Modifies `boot`, `vendor_boot`, and `dtbo` (automatic backup and rollback ZIP saved to `/sdcard/taoyao-6.12-backup/`).

## Upstream & License

Based on upstream [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12). Licensed under `GPL-2.0-only` ([`COPYING`](COPYING)).
