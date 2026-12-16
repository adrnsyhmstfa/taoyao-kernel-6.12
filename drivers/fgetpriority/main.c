// SPDX-License-Identifier: GPL-2.0-only
/*
 * Built-in Android app UID isolation filter for priority syscalls
 * (getpriority, setpriority, ioprio_get, ioprio_set).
 *
 * Replaces ARM64 runtime text-patching / kprobe hooks with a direct
 * inline-called filter before find_user(uid).
 */

#include <linux/cred.h>
#include <linux/fgetpriority.h>
#include <linux/sched.h>
#include <linux/sched/user.h>
#include <linux/seccomp.h>
#include <linux/thread_info.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

#define MIN_APP_PROCESS_UID	10000U
#define AID_USER_OFFSET		100000U

static inline bool fgetpriority_is_seccomp_enabled(void)
{
#ifdef TIF_SECCOMP
	return test_thread_flag(TIF_SECCOMP);
#else
	return !!current->seccomp.mode;
#endif
}

static bool fgetpriority_should_hide(kuid_t target_kuid)
{
	const struct cred *cred = current_cred();
	uid_t cuid, target_uid;
	uid_t caller_user, target_user;
	uid_t caller_app, target_app;

	if (!uid_valid(target_kuid))
		return false;

	if (unlikely(!fgetpriority_is_seccomp_enabled()))
		return false;

	cuid = from_kuid_munged(&init_user_ns, cred->uid);
	target_uid = from_kuid_munged(&init_user_ns, target_kuid);

	/* Resolve caller host UID when running inside a nested user namespace */
	if (unlikely(cred->user_ns && cred->user_ns != &init_user_ns)) {
		kuid_t host_kuid = make_kuid(cred->user_ns, 0);

		if (uid_valid(host_kuid))
			cuid = from_kuid_munged(&init_user_ns, host_kuid);
	}

	caller_user = cuid / AID_USER_OFFSET;
	caller_app = cuid % AID_USER_OFFSET;
	target_user = target_uid / AID_USER_OFFSET;
	target_app = target_uid % AID_USER_OFFSET;

	/* Only filter Android app/isolated callers targeting app/isolated UIDs */
	if (unlikely(caller_app < MIN_APP_PROCESS_UID ||
		     target_app < MIN_APP_PROCESS_UID))
		return false;

	/* Hide cross-profile app queries */
	if (unlikely(caller_user != target_user))
		return true;

	/* Allow querying own UID; hide all other app/isolated UIDs */
	if (likely(caller_app == target_app))
		return false;

	return true;
}

struct user_struct *fgetpriority_find_user(kuid_t uid)
{
	if (fgetpriority_should_hide(uid))
		return NULL;

	return find_user(uid);
}
