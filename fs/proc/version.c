// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>
#include <linux/cred.h>
#include "internal.h"

static int version_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, linux_proc_banner,
		utsname()->sysname,
		utsname()->release,
		utsname()->version);
	return 0;
}

static int version_proc_open(struct inode *inode, struct file *file)
{
	/* COS17_STEALTH_PROC_VERSION */
	if ((current_uid().val % 100000) >= 10000)
		return -EACCES;
	return single_open(file, version_proc_show, NULL);
}

static const struct proc_ops version_proc_ops = {
	.proc_open	= version_proc_open,
	.proc_read	= seq_read,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
};

static int __init proc_version_init(void)
{
	struct proc_dir_entry *pde;

	pde = proc_create("version", 0, NULL, &version_proc_ops);
	pde_make_permanent(pde);
	return 0;
}
fs_initcall(proc_version_init);
