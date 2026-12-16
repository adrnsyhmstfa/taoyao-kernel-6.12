/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_FGETPRIORITY_H
#define _LINUX_FGETPRIORITY_H

#include <linux/sched/user.h>
#include <linux/uidgid.h>

#ifdef CONFIG_FGETPRIORITY
struct user_struct *fgetpriority_find_user(kuid_t uid);
#else
static inline struct user_struct *fgetpriority_find_user(kuid_t uid)
{
	return find_user(uid);
}
#endif

#endif /* _LINUX_FGETPRIORITY_H */
