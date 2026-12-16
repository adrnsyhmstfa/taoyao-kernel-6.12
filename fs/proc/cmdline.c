// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include "internal.h"

#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
#include <linux/jump_label.h>
#include <linux/string.h>
extern struct static_key_false susfs_is_fake_cmdline_or_bootconfig_buffer_set;
extern bool susfs_spoof_cmdline_or_bootconfig(struct seq_file *m);
extern bool susfs_is_current_ksu_domain(void);
#ifdef CONFIG_BOOT_CONFIG
extern bool susfs_has_bootconfig(void);

static void susfs_seq_puts_sanitized_cmdline(struct seq_file *m, const char *cmdline)
{
	static const char vb_key[] = "androidboot.verifiedbootstate=";
	static const char ds_key[] = "androidboot.vbmeta.device_state=";
	const char *p = cmdline;

	while (*p) {
		if (p == cmdline || p[-1] == ' ') {
			if (!strncmp(p, vb_key, sizeof(vb_key) - 1)) {
				seq_puts(m, "androidboot.verifiedbootstate=green");
				p += sizeof(vb_key) - 1;
				while (*p && *p != ' ')
					p++;
				continue;
			}
			if (!strncmp(p, ds_key, sizeof(ds_key) - 1)) {
				seq_puts(m, "androidboot.vbmeta.device_state=locked");
				p += sizeof(ds_key) - 1;
				while (*p && *p != ' ')
					p++;
				continue;
			}
		}
		seq_putc(m, *p++);
	}
}
#endif
#endif

static int cmdline_proc_show(struct seq_file *m, void *v)
{
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	if (static_branch_unlikely(&susfs_is_fake_cmdline_or_bootconfig_buffer_set) &&
	    !susfs_is_current_ksu_domain()) {
#ifdef CONFIG_BOOT_CONFIG
		if (susfs_has_bootconfig()) {
			susfs_seq_puts_sanitized_cmdline(m, saved_command_line);
			seq_putc(m, '\n');
			return 0;
		}
#endif
		if (susfs_spoof_cmdline_or_bootconfig(m)) {
			if (!seq_has_overflowed(m) && (m->count == 0 || m->buf[m->count - 1] != '\n'))
				seq_putc(m, '\n');
			return 0;
		}
	}
#endif
	seq_puts(m, saved_command_line);
	seq_putc(m, '\n');
	return 0;
}

static int __init proc_cmdline_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create_single("cmdline", 0, NULL, cmdline_proc_show);
	pde_make_permanent(pde);
#ifndef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
	pde->size = saved_command_line_len + 1;
#endif
	return 0;
}
fs_initcall(proc_cmdline_init);
