# Linux 6.12 LTS for Xiaomi 12 Lite (`taoyao`) — ColorOS 17 Experimental Port

[![CI](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml/badge.svg?branch=cos17-6.12)](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/actions/workflows/build.yml)
[![License: GPL-2.0-only](https://img.shields.io/badge/License-GPL--2.0--only-blue.svg)](COPYING)

> [!WARNING]
> **Status Eksperimental (`cos17-6.12`):** Branch ini disiapkan untuk eksperimen Linux `6.12.96` LTS (`android16-6.12`) pada port **ColorOS 17 / Android 17** (`taoyao` / SM7325) dan **belum di-build maupun diverifikasi live di perangkat**. Branch [`linux-6.12`](https://github.com/adrnsyhmstfa/taoyao-kernel-6.12/tree/linux-6.12) tetap dipertahankan bersih sebagai mirror upstream [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12) (`v0.34`).

## Branch Layout

- **`cos17-6.12` (default):** Fork eksperimental ColorOS 17 dengan BakaSU + SuSFS v2.4.0 inline hooks + Baseband Guard + Duck Detector stealth + AnyKernel3 ColorOS 17 / Hybrid OrangeFox R12.9 support.
- **`linux-6.12`:** Mirror bersih upstream [`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12) (`v0.34`).

## Adaptasi di `cos17-6.12` (di atas Upstream `Meddax` `v0.34`)

1. **ColorOS 17 Early-Boot SELinux & Zygote Seccomp Gates (`security/selinux/`):**
   - `security/selinux/hooks.c` (`COS17_ENFORCE_GATE`): Memulai SELinux dalam mode permissive saat `selinux_init()` agar second-stage `init` ColorOS 17 tidak hang sebelum userspace `setenforce 1`.
   - `security/selinux/selinuxfs.c` (`COS17_ENFORCE_GATE` & `COS17_ZYGOTE_SECCOMP_GATE`): Menahan flip enforce dini oleh `init`, mengizinkan `setenforce 1` penuh setelah boot, dan melaporkan `1` ke `main`/`zygote64`/`zygote` (`uid == 0`) serta `webview_zygote` agar aplikasi Android 17 tetap mendapat `Seccomp: 2`.
2. **BakaSU + SuSFS v2.4.0 Inline Hooks + Baseband Guard:**
   - Mengganti SukiSU-Nova pada workflow CI menjadi **BakaSU** ([`Baka-SU/BakaSU`](https://github.com/Baka-SU/BakaSU), pinned default `963810b7`, UAPI 6) dengan `CONFIG_KSU_SUSFS=y` dan `CONFIG_BBG=y` (`Baseband Guard`).
   - Menyesuaikan pemanggilan `ksu_handle_sys_read(fd, NULL, NULL)` di `fs/read_write.c` agar cocok dengan signature 3 argumen milik BakaSU.
   - Menghapus sufiks `-dirty` di `KernelSU/kernel/Kbuild` (`COS17_CLEAN_VERSION_NAME`) meski menerapkan patch stealth supercall.
3. **Stealth & Privacy Gates (Duck Detector Hygiene):**
   - `fs/proc/version.c` (`COS17_STEALTH_PROC_VERSION`) dan `kernel/configs.c` (`COS17_STEALTH_IKCONFIG`): Mengembalikan `-EACCES` untuk UID aplikasi pengguna (`(current_uid().val % 100000) >= 10000`) pada `/proc/version` dan `/proc/config.gz`, sembari menjaga akses `system_server` (`< 10000`).
   - `KernelSU/kernel/supercall/supercall.c` (`COS17_STEALTH_SUPERCALL`): Membatasi `KSU_INSTALL_MAGIC2` hanya untuk root (`uid == 0`) atau UID yang diizinkan `allowed_for_su()`.
   - Build host/user distandarkan ke `build-user@build-host`, dan `taoyao_defconfig` menonaktifkan `CONFIG_DEBUG_FS`, `CONFIG_QCOM_STATS`, `CONFIG_MAGIC_SYSRQ`, serta `CONFIG_KPROBES`.
4. **Network & Defconfig Tweaks (`arch/arm64/configs/taoyao_defconfig`):**
   - `CONFIG_LOCALVERSION="-COS17"`, mengaktifkan `CONFIG_NET_SCH_CAKE=y`, `CONFIG_NETFILTER_XT_TARGET_HL=y`, `CONFIG_IP_NF_TARGET_TTL=y`, dan `CONFIG_IP6_NF_TARGET_HL=y` sambil mempertahankan seluruh opsi wajib `LA.UM.9.14` (`ION`, `ASHMEM` Rust, `MEMCG_V1`/`CPUSETS_V1`, `ZRAM` LZ4, `MGLRU`, `EROFS`/`F2FS`).
5. **AnyKernel3 ColorOS 17 & Hybrid OrangeFox (`anykernel/`):**
   - `anykernel/ty-lib.sh`: Menambahkan deteksi partisi `my_manifest`/`my_product` dan properti `ro.build.version.oplusrom` / `ro.oplus.version.*` / brand OPLUS sehingga port ColorOS 17 diklasifikasikan sebagai `gsi_stock_vendor` (bukan abort `Mixed slot detected`), serta mencatat pelestarian ramdisk recovery Hybrid OrangeFox pada `vendor_boot`.

## Catatan Flashing & Keselamatan

> [!CAUTION]
> Berbeda dengan kernel 5.4 Boot-Only, Linux `6.12` GKI memodifikasi **3 partisi sekaligus** (`boot`, `vendor_boot`, dan `dtbo`) untuk menanam modul `.ko` (`vmods/`) dan DTB/DTBO baru, serta menyentuh `vendor_boot` tempat Hybrid OrangeFox R12.9 berada.
> - Installer transaksional [`anykernel/`](anykernel/) otomatis membuat backup dan ZIP rollback di `/sdcard/taoyao-6.12-backup/` sebelum menulis flash.
> - Selalu lakukan **FULL REBOOT** setelah flashing atau perubahan modul/kernel (**jangan pernah Soft Reboot**).

## Build CI Manual (`workflow_dispatch`)

Workflow CI di [`.github/workflows/build.yml`](.github/workflows/build.yml) hanya berjalan via **manual `workflow_dispatch`** (tidak ada auto-build pada `push` atau `pull_request`):

1. Buka tab **Actions** → **Build Kernel (taoyao 6.12 ColorOS 17)** → **Run workflow** pada branch `cos17-6.12`.
2. Pilih `ksu_variant` (`BakaSU-Full`, `none`, atau `both`), `build_profile` (`release` atau `debug`), serta `release_version` / `ksu_ref`.
3. Artefak output berupa archive AnyKernel3 (`taoyao-6.12-COS17-v*-bakasu-full.zip` / `-noksu.zip`) dan simbol debug (`out/.config`, `System.map`, DTB/DTBO).

## Upstream Credit & License

Seluruh porting inti Linux `6.12` LTS (`android16-6.12`) untuk SM7325 / `taoyao`, lapisan kompatibilitas ABI `LA.UM.9.14`, alat verifikasi statis (`cfgcheck`, `dtcheck`, `uapicheck`), dan installer transaksional `ty-lib.sh` berasal dari upstream **[`Meddax/taoyao-kernel-6.12`](https://github.com/Meddax/taoyao-kernel-6.12)**.

Dilisensikan di bawah GNU General Public License v2.0 only (`GPL-2.0-only`). Lihat [`COPYING`](COPYING) dan [`MAINTAINERS`](MAINTAINERS).
