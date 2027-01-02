#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""
Sanitize hidden COS17 / KernelSU / SuSFS / NoMount / fgetpriority / Baseband Guard
identifiers inside a raw vmlinux .BTF blob in place before resolve_btfids runs.

Replacing matched NUL-terminated strings with equal-length unique C identifiers
preserves every BTF string offset and type ID while allowing resolve_btfids to
validate the blob via libbpf and sort named types alphabetically for kernel
btf_find_by_name_kind() binary search.
"""

import hashlib
import re
import struct
import sys

BTF_MAGIC = 0xEB9F
BTF_MAGIC_SWAPPED = 0x9FEB
BTF_VERSION = 1

KSU_SUSFS_RE = re.compile(
    r"(?:^|_)(?:ksu|ksud)_|susfs|kernelsu|bakasu",
    re.IGNORECASE,
)

COS17_RE = re.compile(
    r"(?:^|_)bbg_|nomount|fgetpriority|baseband_guard|"
    r"gphook_|getpriority_hook_|getpriority_kp_|kp_find_user|arm64_branch_patch|"
    r"cos17_rkpvb",
    re.IGNORECASE,
)

KSU_SUSFS_EXACT = frozenset({
    "KERNEL_SU_RC",
    "LH_SUS_PATH_LOOP",
    "OPEN_REDIRECT_HLIST",
    "SUS_AVD_ALLOWED_HLIST",
    "SUS_KSTAT_HLIST",
    "SUS_TYPE_HLIST",
    "UID_SCHEME",
    "access_write",
    "add_mark_on_inode",
    "add_rule_raw",
    "add_try_umount",
    "add_type",
    "add_type_rule",
    "add_typeattribute",
    "add_xperm_rule",
    "add_xperm_rule_raw",
    "allow_list_count",
    "allow_list_node",
    "allow_shell",
    "allowed_for_su",
    "allowlist_mutex",
    "always_allow",
    "app_profile",
    "backup_sepolicy",
    "block_modules_param_ops",
    "block_modules_param_set",
    "cache_sid",
    "cached_adbd_sid",
    "cached_init_sid",
    "cached_manager_apk_path",
    "cached_su_sid",
    "cached_zygote_next_sid",
    "cached_zygote_sid",
    "calculate_f_flags_wrapper",
    "check_argv",
    "check_block",
    "copy_config_to_buf",
    "crown_manager",
    "default_non_root_profile",
    "default_root_profile",
    "detect_conflict_thread",
    "disable_seccomp",
    "do_check_fastbootd",
    "do_check_safemode",
    "do_disable_escape_to_root",
    "do_dynamic_manager",
    "do_get_allow_list",
    "do_get_allow_list_common",
    "do_get_app_profile",
    "do_get_deny_list",
    "do_get_feature",
    "do_get_full_version",
    "do_get_hook_type",
    "do_get_info",
    "do_get_info_legacy",
    "do_get_kernel_patch_implement",
    "do_get_manager_appid",
    "do_get_managers",
    "do_get_driver_name",
    "fgp_control",
    "fgp_exit",
    "fgp_init",
    "do_get_sulog_fd",
    "do_get_wrapper_fd",
    "do_grant_root",
    "do_lookup_symbols",
    "do_manage_mark",
    "do_new_get_allow_list",
    "do_new_get_allow_list_common",
    "do_new_get_deny_list",
    "do_nuke_ext4_sysfs",
    "do_persistent_allow_list",
    "do_report_event",
    "do_set_app_profile",
    "do_set_feature",
    "do_set_init_pgrp",
    "do_set_sepolicy",
    "do_track_throne",
    "do_uid_granted_root",
    "do_uid_should_umount",
    "do_umount_for_current_task",
    "dynamic_manager",
    "escape_to_root_for_adb_root",
    "escape_to_root_for_init",
    "escape_with_root_profile",
    "fake_cmdline_or_bootconfig",
    "fake_status",
    "fake_status_initialize_key",
    "find_kernel_symbol_exact",
    "find_kernel_symbol_exact_cb",
    "fops_proxy",
    "force_feature_param_ops",
    "force_feature_param_set",
    "g_watch",
    "get_avtab_node",
    "get_pkg_from_apk_dir_path",
    "get_pkg_from_apk_path",
    "get_user_arg_ptr",
    "handle_sel_write_access",
    "handle_sel_write_context",
    "handle_selinux_inode_post_setxattr",
    "handle_selinux_inode_setxattr",
    "handle_selinux_setprocattr",
    "handle_selinux_setselfattr",
    "handle_sepolicy",
    "has_v1_signature_file",
    "init_session_keyring",
    "initialize_fake_status",
    "is_adbd",
    "is_first_zygote",
    "is_init_second_stage_not_executed",
    "is_libadbroot_ok",
    "is_manager",
    "is_manager_apk",
    "is_selinux_setup",
    "is_uid_exist",
    "is_zygote",
    "is_zygote_next",
    "kAdbd",
    "kallsyms_on_each_match_symbol_fn",
    "kernel_adb_root_feature_get",
    "kernel_adb_root_feature_set",
    "kernel_patch_type",
    "kernel_umount_feature_get",
    "kernel_umount_feature_set",
    "kernel_umount_handler",
    "load_module_rc_once",
    "lookup_symbol_variant_cb",
    "manage_try_umount",
    "manager_or_root",
    "migrate_profile",
    "my_actor",
    "my_write_access",
    "non_root_profile",
    "nuke_ext4_sysfs",
    "on_boot_completed",
    "on_module_mounted",
    "on_post_fs_data",
    "only_manager",
    "only_root",
    "open_module_rc",
    "orig_access_write",
    "pagemap_zero_range",
    "parse_feature_id",
    "phys_from_virt",
    "priority_uid_filter_bitmap",
    "profile_valid",
    "put_perm_data",
    "read_iter_proxy",
    "read_proxy",
    "reboot_handler_pre",
    "release_perm_data",
    "remove_avtab_node",
    "require_load_policy_perm",
    "reset_avc_cache",
    "resolve_symbol_variant",
    "root_profile",
    "scan_call_to",
    "sdcard_cleanup_dwork",
    "sdcard_cleanup_scheduled",
    "search_manager",
    "sel_context_str_to_sid",
    "selinux_hide_feature_get",
    "selinux_hide_feature_set",
    "selinux_hide_handler",
    "selinux_hide_mutex",
    "selinux_write_op",
    "sepol_expected_argc",
    "sepol_read_cmd_header",
    "sepol_read_string",
    "sepol_require_not_all",
    "set_type_state",
    "setup_ld_preload",
    "setup_mount_ns",
    "setup_selinux",
    "shell_su_adb_only_feature_get",
    "shell_su_adb_only_feature_set",
    "shell_su_adb_only_handler",
    "statfs_by_dentry_wrapper",
    "stop_execve_hook",
    "stop_init_rc_hook",
    "su_compat_feature_get",
    "su_compat_feature_set",
    "su_compat_handler",
    "ksuflags_override",
    "ksuver_override",
    "sulog_buf",
    "sulog_feature_get",
    "sulog_feature_set",
    "sulog_handler",
    "sulog_index_next",
    "sulog_queue",
    "sus_mnt_id_ctr",
    "sus_path_uid_filter_bitmap",
    "symbol_region",
    "throne_tracker_mutex",
    "track_throne",
    "transive_to_domain",
    "try_dump_kp_symbol_addr",
    "try_umount",
    "uid_policy_fops",
    "uid_policy_poll",
    "uid_policy_read",
    "uid_policy_release",
    "unwatch_one_dir",
    "vol_detector_connect",
    "vol_detector_disconnect",
    "vol_detector_event",
    "vol_detector_exit",
    "vol_detector_handler",
    "vol_detector_ids",
    "vol_detector_init",
    "volumedown_pressed_count",
    "volumeup_pressed_count",
    "watch_dir",
    "watch_one_dir",
})

COS17_EXACT = frozenset({
    "cos17_init_enforce_skipped",
    "dummy_key_free_preparse",
    "dummy_key_instantiate",
    "ikconfig_open",
    # NoMount structs, functions, and globals
    "nm_actor_proxy",
    "nm_add_rule_locked",
    "nm_alloc_child_array",
    "nm_alloc_dir_node",
    "nm_alloc_leaf",
    "nm_alloc_rule_array",
    "nm_backing_gone",
    "nm_binding_matches_rule",
    "nm_block_isolated_uids",
    "nm_cached_inode_set",
    "nm_cached_inode_test",
    "nm_child",
    "nm_child_array",
    "nm_clear_dops_sb",
    "nm_clear_state",
    "nm_compat_ioctl",
    "nm_copy_rule",
    "nm_d_revalidate",
    "nm_d_revalidate_common",
    "nm_d_revalidate_snapshot",
    "nm_d_weak_revalidate",
    "nm_del_hdr",
    "nm_del_rule_locked",
    "nm_delete_child_locked",
    "nm_destroy_hijacked_inode",
    "nm_destroy_virtual_inode",
    "nm_detach_leaf_locked",
    "nm_dir_fops",
    "nm_dir_iops",
    "nm_dir_iterate_dir",
    "nm_dir_llseek",
    "nm_dir_lookup",
    "nm_dir_node",
    "nm_dir_ops",
    "nm_dir_put",
    "nm_dir_rcu_free",
    "nm_dops",
    "nm_dops_slot",
    "nm_emit_virtual_children",
    "nm_encode_fh",
    "nm_file_end_write",
    "nm_file_fops",
    "nm_file_iops",
    "nm_find_leaf",
    "nm_find_leaf_in_dir",
    "nm_find_sb_orig_dops",
    "nm_free_leaf",
    "nm_fsync",
    "nm_generate_virtual_topology",
    "nm_get_link",
    "nm_get_or_init_sb_dops",
    "nm_get_real_iop",
    "nm_getattr",
    "nm_hijack_dentry_ops",
    "nm_hijack_dir_ops",
    "nm_hijack_superblock",
    "nm_hijacked_drop_inode",
    "nm_hijacked_evict_inode",
    "nm_hijacked_iterate_dir",
    "nm_hijacked_link",
    "nm_hijacked_lookup",
    "nm_hijacked_put_super",
    "nm_hijacked_rename",
    "nm_hijacked_rmdir",
    "nm_hijacked_unlink",
    "nm_init_fake_dops",
    "nm_init_prealloc_inode",
    "nm_inject_child_locked",
    "nm_inode_info",
    "nm_inode_matches_attrs",
    "nm_inode_matches_binding",
    "nm_install_export_hook",
    "nm_child_bloom_maybe",
    "nm_child_bloom_set",
    "nm_is_immutable_fs",
    "nm_is_kernfs",
    "nm_is_our_dops",
    "nm_is_pseudo_fs",
    "nm_iterate_view",
    "nm_key_payload",
    "nm_key_preparse",
    "nm_key_type",
    "nm_leaf",
    "nm_leaf_put",
    "nm_leaves_ht",
    "nm_listxattr",
    "nm_llseek",
    "nm_materialize_rule",
    "nm_mmap",
    "nm_mutex",
    "nm_name_hash",
    "nm_name_salt",
    "nm_open",
    "nm_payload",
    "nm_prepare_native_file",
    "nm_prepare_rule",
    "nm_process_payload",
    "nm_proxy_ctx",
    "nm_prune_empty_virtual_dirs_locked",
    "nm_publish_child_view_locked",
    "nm_publish_rules_locked",
    "nm_read_iter",
    "nm_rebind_path",
    "nm_reboot_nb",
    "nm_reboot_notify",
    "nm_rebuild_children",
    "nm_reclaim",
    "nm_reclaim_lock",
    "nm_reclaim_work",
    "nm_release",
    "nm_resolve_anchor_locked",
    "nm_resolve_rule_from_leaf",
    "nm_restore_superblocks",
    "nm_retired_arrays",
    "nm_retired_dirs",
    "nm_retired_leaves",
    "nm_retire_array_locked",
    "nm_retire_leaf_locked",
    "nm_rule",
    "nm_rule_array",
    "nm_rule_array_free",
    "nm_rule_hdr",
    "nm_rule_info",
    "nm_rule_needs_readdir",
    "nm_rules_need_readdir",
    "nm_rules_overlap",
    "nm_sb_list",
    "nm_select_rule",
    "nm_setattr",
    "nm_shutdown_release",
    "nm_shutdown_released",
    "nm_sop",
    "nm_sop_rcu_free",
    "nm_splice_read",
    "nm_splice_write",
    "nm_sync_inode_size",
    "nm_uid_add",
    "nm_uid_array",
    "nm_uid_check_arm",
    "nm_uid_check_disarm",
    "nm_uid_check_key",
    "nm_uid_check_live",
    "nm_uid_del",
    "nm_uid_gate_needed",
    "nm_uids",
    "nm_unhook_superblock_locked",
    "nm_unlocked_ioctl",
    "nm_unwrap_virtual_backing",
    "nm_virtual_parent_rules",
    "nm_visible_mode",
    "nm_want_write_trylock",
    "nm_write_iter",
    "nm_xattr__get",
    "nm_xattr_get",
    "nm_xattr_get_ancestor_selinux",
    "nm_xattr_proxy",
    "nm_xattr_set",
})


def collect_referenced_name_offsets(buf: bytes, endian: str, type_start: int, type_len: int) -> set:
    """Walk all BTF type entries and return every referenced string offset."""
    refs = set()
    pos = type_start
    end = type_start + type_len
    type_fmt = endian + "III"
    u32_fmt = endian + "I"

    while pos < end:
        if pos + 12 > end:
            raise ValueError(f"Truncated btf_type at offset {pos:#x}")
        name_off, info, _size_or_type = struct.unpack_from(type_fmt, buf, pos)
        pos += 12
        if name_off:
            refs.add(name_off)

        kind = (info >> 24) & 0x1F
        vlen = info & 0xFFFF

        if kind == 1:  # INT
            pos += 4
        elif kind == 3:  # ARRAY
            pos += 12
        elif kind in (4, 5):  # STRUCT, UNION
            for _ in range(vlen):
                m_name = struct.unpack_from(u32_fmt, buf, pos)[0]
                if m_name:
                    refs.add(m_name)
                pos += 12
        elif kind == 6:  # ENUM
            for _ in range(vlen):
                e_name = struct.unpack_from(u32_fmt, buf, pos)[0]
                if e_name:
                    refs.add(e_name)
                pos += 8
        elif kind == 13:  # FUNC_PROTO
            for _ in range(vlen):
                p_name = struct.unpack_from(u32_fmt, buf, pos)[0]
                if p_name:
                    refs.add(p_name)
                pos += 8
        elif kind == 14:  # VAR
            pos += 4
        elif kind == 15:  # DATASEC
            pos += vlen * 12
        elif kind == 17:  # DECL_TAG
            pos += 4
        elif kind == 19:  # ENUM64
            for _ in range(vlen):
                e_name = struct.unpack_from(u32_fmt, buf, pos)[0]
                if e_name:
                    refs.add(e_name)
                pos += 12
        elif kind in (0, 2, 7, 8, 9, 10, 11, 12, 16, 18):
            pass
        else:
            raise ValueError(f"Unsupported BTF kind {kind} at offset {pos - 12:#x}")

    if pos != end:
        raise ValueError(f"BTF type section overrun: {pos:#x} != {end:#x}")
    return refs


def should_hide(name: str, hide_ksu_susfs: bool, hide_cos17: bool) -> bool:
    if not name:
        return False
    base = name.split(".", 1)[0]
    if base.startswith("__kcfi_typeid_"):
        base = base[14:]
    if hide_ksu_susfs:
        if KSU_SUSFS_RE.search(name):
            return True
        if base in KSU_SUSFS_EXACT:
            return True
    if hide_cos17:
        if COS17_RE.search(name):
            return True
        if base in COS17_EXACT:
            return True
    return False


def make_replacement(orig: str, length: int, idx: int, used: set) -> bytes:
    """Generate a unique, valid C identifier of exact byte length `length`."""
    salt = 0
    while True:
        digest = hashlib.sha256(f"{orig}:{idx}:{salt}".encode("utf-8")).hexdigest()
        if length == 1:
            cand = "k"
        elif length <= 4:
            cand = ("k" + digest)[:length]
        else:
            prefix = f"k_{idx:x}_"
            if len(prefix) < length:
                cand = (prefix + digest)[:length]
            else:
                cand = ("k_" + digest)[:length]
        if len(cand) == length and cand not in used:
            used.add(cand)
            return cand.encode("ascii")
        salt += 1


def sanitize_btf(path: str, hide_ksu_susfs: bool, hide_cos17: bool) -> int:
    data = bytearray(open(path, "rb").read())
    if len(data) < 24:
        raise ValueError(f"BTF file too small ({len(data)} bytes): {path}")

    magic_le = struct.unpack_from("<H", data, 0)[0]
    if magic_le == BTF_MAGIC:
        endian = "<"
    elif magic_le == BTF_MAGIC_SWAPPED:
        endian = ">"
    else:
        raise ValueError(f"Invalid BTF magic {magic_le:#x} in {path}")

    _magic, version, _flags, hdr_len, type_off, type_len, str_off, str_len = (
        struct.unpack_from(endian + "HBBIIIII", data, 0)
    )
    if version != BTF_VERSION or hdr_len < 24:
        raise ValueError(f"Unsupported BTF header (version={version}, hdr_len={hdr_len})")

    type_start = hdr_len + type_off
    str_start = hdr_len + str_off
    str_end = str_start + str_len
    if type_start + type_len > len(data) or str_end > len(data) or str_len < 1:
        raise ValueError("BTF section bounds exceed file size")
    if data[str_start] != 0 or data[str_end - 1] != 0:
        raise ValueError("BTF string section not NUL-delimited")

    refs = collect_referenced_name_offsets(data, endian, type_start, type_len)

    # Enumerate all NUL-delimited strings in str_sec and ensure no suffix sharing
    # touches any string we rewrite.
    entries = []
    used = set()
    off = 1
    while off < str_len:
        nul = data.find(b"\x00", str_start + off, str_end)
        if nul == -1:
            raise ValueError(f"Unterminated BTF string at str_off={off}")
        end_rel = nul - str_start
        raw = bytes(data[str_start + off : nul])
        s = raw.decode("utf-8", errors="replace")
        entries.append((off, end_rel, s))
        used.add(s)
        off = end_rel + 1

    # Build sorted list of referenced offsets for quick suffix-sharing detection
    sorted_refs = sorted(refs)
    import bisect

    replaced = 0
    for start_rel, end_rel, s in entries:
        if not should_hide(s, hide_ksu_susfs, hide_cos17):
            continue
        # Ensure no BTF record points into the middle of this string
        pos = bisect.bisect_right(sorted_refs, start_rel)
        if pos < len(sorted_refs) and sorted_refs[pos] < end_rel:
            raise ValueError(
                f"Refusing to rewrite suffix-shared BTF string {s!r} "
                f"[{start_rel}, {end_rel}) referenced at {sorted_refs[pos]}"
            )
        length = end_rel - start_rel
        repl = make_replacement(s, length, replaced + 1, used)
        data[str_start + start_rel : str_start + end_rel] = repl
        replaced += 1

    if replaced:
        with open(path, "wb") as f:
            f.write(data)
    return replaced


def main(argv: list) -> int:
    hide_ksu_susfs = False
    hide_cos17 = False
    paths = []
    for arg in argv[1:]:
        if arg == "--ksu-susfs":
            hide_ksu_susfs = True
            hide_cos17 = True
        elif arg == "--cos17":
            hide_cos17 = True
        elif arg.startswith("-"):
            print(f"Unknown option: {arg}", file=sys.stderr)
            return 2
        else:
            paths.append(arg)

    if len(paths) != 1 or not (hide_ksu_susfs or hide_cos17):
        print(
            "Usage: sanitize-btf.py [--ksu-susfs] [--cos17] <btf-file>",
            file=sys.stderr,
        )
        return 2

    sanitize_btf(paths[0], hide_ksu_susfs, hide_cos17)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
