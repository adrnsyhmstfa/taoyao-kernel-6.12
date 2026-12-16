# taoyao-kernel-6.12 (ColorOS 17)

[![CI](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml/badge.svg?branch=cos17-6.12)](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](COPYING)

Linux `6.12.96` LTS (`android16-6.12`) kernel untuk **Xiaomi 12 Lite (`taoyao` / SM7325)** — port **ColorOS 17**.

> [!NOTE]
> Branch `cos17-6.12` masih bersifat eksperimental dan belum diverifikasi live di perangkat.

## Branches

- **`cos17-6.12`** *(default)* — Adaptasi ColorOS 17.
- **`linux-6.12`** — Mirror bersih upstream [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12).

## Ringkasan Adaptasi

- **ColorOS 17 / Android 17:** Gate early-boot SELinux & Zygote seccomp.
- **Root & Proteksi:** [BakaSU](https://github.com/Baka-SU/BakaSU) + SuSFS v2.4.0 inline hooks + Baseband Guard.
- **Stealth & Hardening:** Pembatasan akses `/proc/version`, `/proc/config.gz`, & supercall, serta penonaktifan opsi debug di `taoyao_defconfig`.
- **Jaringan & Installer:** Dukungan `CAKE` / `TTL` / `HL` dan deteksi ROM ColorOS 17 + Hybrid OrangeFox R12.9 di [`anykernel/`](anykernel/).

## Build & Flashing

- **CI Manual:** Jalankan workflow **Build Kernel (taoyao 6.12 ColorOS 17)** ([`build.yml`](.github/workflows/build.yml)) via **Actions → Run workflow** (`BakaSU-Full`, `none`, atau `both`).
- **Flashing:** Kernel memodifikasi `boot`, `vendor_boot`, dan `dtbo` (backup & rollback ZIP otomatis dibuat di `/sdcard/taoyao-6.12-backup/`). Selalu lakukan **Full Reboot** setelah flashing (jangan Soft Reboot).

## Upstream & License

Berbasis upstream [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12). Dilisensikan di bawah `GPL-2.0-only` ([`COPYING`](COPYING)).
