// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>
#include <linux/cred.h>
#ifdef CONFIG_UTS_QGKI_NETMGRD_COMPAT
#include <linux/sched.h>
#include <linux/version.h>
#endif
#include "internal.h"

#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
#include <linux/jump_label.h>
#include <linux/rwsem.h>
extern struct static_key_false susfs_is_uname_spoof_buffer_set;
extern void susfs_spoof_uname(struct new_utsname *tmp);
#endif

static int version_proc_show(struct seq_file *m, void *v)
{
	struct new_utsname tmp;
#ifdef CONFIG_UTS_QGKI_NETMGRD_COMPAT
	kuid_t euid = current_euid();
	char comm[TASK_COMM_LEN];
#endif

	/* COS17_STEALTH_PROC_VERSION */
	if ((current_uid().val % 100000) >= 10000)
		return -EACCES;

	down_read(&uts_sem);
	memcpy(&tmp, utsname(), sizeof(tmp));
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
	if (static_branch_unlikely(&susfs_is_uname_spoof_buffer_set))
		susfs_spoof_uname(&tmp);
#endif
	up_read(&uts_sem);

#ifdef CONFIG_UTS_QGKI_NETMGRD_COMPAT
	if (uid_eq(euid, GLOBAL_ROOT_UID) || __kuid_val(euid) == 1001) {
		get_task_comm(comm, current->group_leader);
		if (!strcmp(comm, "netmgrd"))
			snprintf(tmp.release, sizeof(tmp.release),
				 "%u.%u.%u-qgki",
				 LINUX_VERSION_MAJOR,
				 LINUX_VERSION_PATCHLEVEL,
				 LINUX_VERSION_SUBLEVEL);
	}
#endif

	seq_printf(m, linux_proc_banner,
		tmp.sysname,
		tmp.release,
		tmp.version);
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
