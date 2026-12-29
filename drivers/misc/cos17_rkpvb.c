// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in stealth per-task ARM64 hardware breakpoint patch for RKP CBOR
 * provisioning key 8 (vb_state) on com.eltavine.duckdetector.
 *
 * Requires no CONFIG_MODULES, no /proc/modules, no sysfs/procfs nodes,
 * and no userspace helper: auto-resolves i2d_ASN1_OCTET_STRING directly
 * from the target process's mapped conscrypt libcrypto.so / libjavacrypto.so.
 */

#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/sched/mm.h>
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/elf.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/refcount.h>
#include <linux/jiffies.h>
#include <linux/time64.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>
#include <linux/thread_info.h>
#include <linux/ptrace.h>
#include <linux/pid.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <asm/barrier.h>
#include <asm/debug-monitors.h>
#include <asm/hw_breakpoint.h>
#include <asm/sysreg.h>
#include <asm/processor.h>

#if defined(CONFIG_ARM64) && defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_TRACEPOINTS)

#ifndef DT_GNU_HASH
#define DT_GNU_HASH 0x6ffffef5
#endif

#define COS17_RKPVB_AID_APP_START	10000
#define COS17_RKPVB_AID_APP_END		19999
#define COS17_RKPVB_AID_USER_OFFSET	100000
#define COS17_RKPVB_MAX_TRACKED		32
#define COS17_RKPVB_MAX_ARMED		1024
#define COS17_RKPVB_SCAN_MAX		512
#define COS17_RKPVB_PATCH_MAX		512
#define COS17_RKPVB_CBOR_MAX_DEPTH	16
#define COS17_RKPVB_MAX_LOADS		16
#define COS17_RKPVB_MAX_SYMS		200000
#define COS17_RKPVB_MAX_TABLE_BYTES	(8UL << 20)
#define COS17_RKPVB_REAP_DELAY		(60 * HZ)

static const char cos17_rkpvb_target_pkg[] = "com.eltavine.duckdetector";
static const char cos17_rkpvb_target_sym[] = "i2d_ASN1_OCTET_STRING";

static inline bool cos17_rkpvb_is_app_uid(kuid_t uid)
{
	u32 appid = __kuid_val(uid) % COS17_RKPVB_AID_USER_OFFSET;

	return appid >= COS17_RKPVB_AID_APP_START &&
	       appid <= COS17_RKPVB_AID_APP_END;
}

static inline bool cos17_rkpvb_comm_match(const char *comm)
{
	return strstr(comm, "duckdetector") != NULL ||
	       strncmp(comm, "com.eltavine.", 13) == 0;
}

/* ---- tracked process table (atomic-context safe: spinlock only) ---- */
struct cos17_rkpvb_proc {
	pid_t tgid;
	char state;		/* 0 = empty, 'U' = unconfirmed, 'Y' = confirmed */
	u64 born;
	u64 last;
	unsigned long bp_addr;
};

static struct cos17_rkpvb_proc cos17_rkpvb_tracked[COS17_RKPVB_MAX_TRACKED];
static u64 cos17_rkpvb_tracked_tick;
static DEFINE_SPINLOCK(cos17_rkpvb_tracked_lock);

static inline u64 cos17_rkpvb_proc_born(struct task_struct *t)
{
	return t->group_leader->start_time;
}

static char cos17_rkpvb_tgid_state(pid_t tgid, u64 born, unsigned long *out_va)
{
	unsigned long flags;
	char s = 0;
	unsigned long va = 0;
	int i;

	spin_lock_irqsave(&cos17_rkpvb_tracked_lock, flags);
	for (i = 0; i < COS17_RKPVB_MAX_TRACKED; i++) {
		if (cos17_rkpvb_tracked[i].state &&
		    cos17_rkpvb_tracked[i].tgid == tgid &&
		    cos17_rkpvb_tracked[i].born == born) {
			s = cos17_rkpvb_tracked[i].state;
			va = cos17_rkpvb_tracked[i].bp_addr;
			cos17_rkpvb_tracked[i].last = ++cos17_rkpvb_tracked_tick;
			break;
		}
	}
	spin_unlock_irqrestore(&cos17_rkpvb_tracked_lock, flags);
	if (out_va)
		*out_va = va;
	return s;
}

static void cos17_rkpvb_set_tgid_state(pid_t tgid, u64 born, char state)
{
	unsigned long flags;
	int i, slot = -1, lru = 0;

	spin_lock_irqsave(&cos17_rkpvb_tracked_lock, flags);
	for (i = 0; i < COS17_RKPVB_MAX_TRACKED; i++) {
		if (cos17_rkpvb_tracked[i].state &&
		    cos17_rkpvb_tracked[i].tgid == tgid &&
		    cos17_rkpvb_tracked[i].born == born) {
			if (state == 'Y' || cos17_rkpvb_tracked[i].state != 'Y')
				cos17_rkpvb_tracked[i].state = state;
			cos17_rkpvb_tracked[i].last = ++cos17_rkpvb_tracked_tick;
			goto out;
		}
		if (!cos17_rkpvb_tracked[i].state) {
			if (slot < 0)
				slot = i;
		} else if (cos17_rkpvb_tracked[i].last < cos17_rkpvb_tracked[lru].last) {
			lru = i;
		}
	}
	if (slot < 0)
		slot = lru;
	cos17_rkpvb_tracked[slot].tgid = tgid;
	cos17_rkpvb_tracked[slot].born = born;
	cos17_rkpvb_tracked[slot].state = state;
	cos17_rkpvb_tracked[slot].bp_addr = 0;
	cos17_rkpvb_tracked[slot].last = ++cos17_rkpvb_tracked_tick;
out:
	spin_unlock_irqrestore(&cos17_rkpvb_tracked_lock, flags);
}

static void cos17_rkpvb_set_tgid_va(pid_t tgid, u64 born, unsigned long va)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&cos17_rkpvb_tracked_lock, flags);
	for (i = 0; i < COS17_RKPVB_MAX_TRACKED; i++) {
		if (cos17_rkpvb_tracked[i].state &&
		    cos17_rkpvb_tracked[i].tgid == tgid &&
		    cos17_rkpvb_tracked[i].born == born) {
			cos17_rkpvb_tracked[i].bp_addr = va;
			cos17_rkpvb_tracked[i].last = ++cos17_rkpvb_tracked_tick;
			break;
		}
	}
	spin_unlock_irqrestore(&cos17_rkpvb_tracked_lock, flags);
}

/* ---- CBOR definite-length parser & key 8 vb_state rewriter ---- */
static bool cos17_rkpvb_is_vb_word(const unsigned char *p, int n)
{
	if (n == 5 && !memcmp(p, "green", 5))
		return true;
	if (n == 6 && !memcmp(p, "orange", 6))
		return true;
	if (n == 6 && !memcmp(p, "yellow", 6))
		return true;
	if (n == 3 && !memcmp(p, "red", 3))
		return true;
	return false;
}

static int cos17_rkpvb_cbor_head(const unsigned char *p, int avail,
				 u64 *arg, int *hdr)
{
	int ai, n, i;
	u64 v = 0;

	if (avail < 1)
		return -1;
	ai = p[0] & 0x1f;
	if (ai < 24) {
		*arg = ai;
		*hdr = 1;
		return p[0] >> 5;
	}
	if (ai > 27)
		return -1;
	n = 1 << (ai - 24);
	if (avail < 1 + n)
		return -1;
	for (i = 1; i <= n; i++)
		v = (v << 8) | p[i];
	*arg = v;
	*hdr = 1 + n;
	return p[0] >> 5;
}

static int cos17_rkpvb_cbor_item_len(const unsigned char *p, int avail, int depth)
{
	u64 arg, i, count;
	int hdr, mt, n, each;

	if (depth > COS17_RKPVB_CBOR_MAX_DEPTH)
		return 0;
	mt = cos17_rkpvb_cbor_head(p, avail, &arg, &hdr);
	if (mt < 0)
		return 0;
	switch (mt) {
	case 0:
	case 1:
	case 7:
		return hdr;
	case 2:
	case 3:
		return arg <= (u64)(avail - hdr) ? hdr + (int)arg : 0;
	case 4:
	case 5:
		if (arg > (u64)avail)
			return 0;
		count = (mt == 5) ? arg * 2 : arg;
		n = hdr;
		for (i = 0; i < count; i++) {
			each = cos17_rkpvb_cbor_item_len(p + n, avail - n, depth + 1);
			if (!each)
				return 0;
			n += each;
		}
		return n;
	case 6:
		each = cos17_rkpvb_cbor_item_len(p + hdr, avail - hdr, depth + 1);
		return each ? hdr + each : 0;
	}
	return 0;
}

static int cos17_rkpvb_patch_vb(unsigned char *buf, int len, bool *did_edit)
{
	u64 pairs, kval, vval, i;
	int hdr, khdr, vhdr, kmt, vmt, klen, vlen, off, keypos;

	*did_edit = false;
	if (cos17_rkpvb_cbor_head(buf, len, &pairs, &hdr) != 5 || pairs > (u64)len)
		return len;
	off = hdr;
	for (i = 0; i < pairs; i++) {
		keypos = off;
		klen = cos17_rkpvb_cbor_item_len(buf + off, len - off, 1);
		if (!klen)
			return len;
		kmt = cos17_rkpvb_cbor_head(buf + off, len - off, &kval, &khdr);
		off += klen;

		vlen = cos17_rkpvb_cbor_item_len(buf + off, len - off, 1);
		if (!vlen)
			return len;
		vmt = cos17_rkpvb_cbor_head(buf + off, len - off, &vval, &vhdr);

		if (kmt == 0 && kval == 8 && vmt == 3 &&
		    cos17_rkpvb_is_vb_word(buf + off + vhdr, (int)vval)) {
			if (vval == 5)
				return len;
			if (vval > 5) {
				int tail = off + vlen;
				int shrink = vlen - 6;

				buf[off] = 0x60 | 5;
				memcpy(buf + off + 1, "green", 5);
				if (shrink)
					memmove(buf + off + 6, buf + tail, len - tail);
				*did_edit = true;
				return len - shrink;
			}
			buf[keypos + khdr - 1] = 0x09;
			*did_edit = true;
			return len;
		}
		off += vlen;
	}
	return len;
}

/* ---- tagged-pointer-safe atomic user memory access ---- */
#ifdef TASK_SIZE_MAX
#define COS17_RKPVB_USER_TOP TASK_SIZE_MAX
#elif defined(TASK_SIZE_64)
#define COS17_RKPVB_USER_TOP TASK_SIZE_64
#else
#define COS17_RKPVB_USER_TOP (UL(1) << VA_BITS)
#endif

#ifndef untagged_addr
#define untagged_addr(addr) ((unsigned long)(addr) & ~(0xffUL << 56))
#endif

static bool cos17_rkpvb_user_range_ok(unsigned long uaddr, size_t n)
{
	unsigned long a = untagged_addr(uaddr);

	return n <= COS17_RKPVB_USER_TOP && a <= COS17_RKPVB_USER_TOP - n;
}

static int cos17_rkpvb_peek_user(void *dst, unsigned long uaddr, size_t n)
{
	unsigned long left;

	if (!uaddr || !cos17_rkpvb_user_range_ok(uaddr, n))
		return -EFAULT;
	pagefault_disable();
	left = __copy_from_user_inatomic(dst, (const void __user *)uaddr, n);
	pagefault_enable();
	return left ? -EFAULT : 0;
}

static int cos17_rkpvb_poke_user(unsigned long uaddr, const void *src, size_t n)
{
	unsigned long left;

	if (!uaddr || !cos17_rkpvb_user_range_ok(uaddr, n))
		return -EFAULT;
	pagefault_disable();
	left = __copy_to_user_inatomic((void __user *)uaddr, src, n);
	pagefault_enable();
	return left ? -EFAULT : 0;
}

static bool cos17_rkpvb_cmdline_matches(void)
{
	struct mm_struct *mm = current->mm;
	char buf[sizeof(cos17_rkpvb_target_pkg)];
	unsigned long start;

	if (!mm)
		return false;
	start = READ_ONCE(mm->arg_start);
	if (!start)
		return false;
	if (cos17_rkpvb_peek_user(buf, start, sizeof(buf)))
		return false;
	return memcmp(buf, cos17_rkpvb_target_pkg, sizeof(buf)) == 0;
}

/* ---- ARM64 single-step past custom hardware breakpoint ---- */
#define COS17_BCR_E		0x1ULL
#define COS17_BCR_PMC_MASK	(0x3ULL << 1)
#define COS17_BCR_PMC_EL0	((u64)AARCH64_BREAKPOINT_EL0 << 1)

#define COS17_BCR_R(n) case n: AARCH64_DBG_READ(n, bcr, v); break
#define COS17_BCR_W(n) case n: AARCH64_DBG_WRITE(n, bcr, v); break

static u64 cos17_rkpvb_bcr_read(int n)
{
	u64 v = 0;

	switch (n) {
	COS17_BCR_R(0); COS17_BCR_R(1); COS17_BCR_R(2); COS17_BCR_R(3);
	COS17_BCR_R(4); COS17_BCR_R(5); COS17_BCR_R(6); COS17_BCR_R(7);
	COS17_BCR_R(8); COS17_BCR_R(9); COS17_BCR_R(10); COS17_BCR_R(11);
	COS17_BCR_R(12); COS17_BCR_R(13); COS17_BCR_R(14); COS17_BCR_R(15);
	}
	return v;
}

static void cos17_rkpvb_bcr_write(int n, u64 v)
{
	switch (n) {
	COS17_BCR_W(0); COS17_BCR_W(1); COS17_BCR_W(2); COS17_BCR_W(3);
	COS17_BCR_W(4); COS17_BCR_W(5); COS17_BCR_W(6); COS17_BCR_W(7);
	COS17_BCR_W(8); COS17_BCR_W(9); COS17_BCR_W(10); COS17_BCR_W(11);
	COS17_BCR_W(12); COS17_BCR_W(13); COS17_BCR_W(14); COS17_BCR_W(15);
	}
}

static int cos17_rkpvb_brps_here(void)
{
	int n = (int)((read_sysreg(id_aa64dfr0_el1) >> 12) & 0xf) + 1;

	return n > ARM_MAX_BRP ? ARM_MAX_BRP : n;
}

static void cos17_rkpvb_step_over(struct pt_regs *regs)
{
	struct debug_info *di = &current->thread.debug;
	int i, n;

	if (!user_mode(regs) || di->bps_disabled)
		return;

	di->bps_disabled = 1;
	n = cos17_rkpvb_brps_here();
	for (i = 0; i < n; i++) {
		u64 ctrl = cos17_rkpvb_bcr_read(i);

		if ((ctrl & COS17_BCR_E) &&
		    (ctrl & COS17_BCR_PMC_MASK) == COS17_BCR_PMC_EL0)
			cos17_rkpvb_bcr_write(i, ctrl & ~COS17_BCR_E);
	}
	isb();

	if (di->wps_disabled)
		return;

	if (test_thread_flag(TIF_SINGLESTEP))
		di->suspended_step = 1;
	else
		user_enable_single_step(current);
}

/* ---- breakpoint handler (atomic context) ---- */
struct cos17_rkpvb_asn1_peek {
	int length;
	int type;
	unsigned long data;
};

static void cos17_rkpvb_patch_hit(struct pt_regs *regs)
{
	struct cos17_rkpvb_asn1_peek st;
	unsigned long obj;
	unsigned char kbuf[COS17_RKPVB_PATCH_MAX];
	int newlen;
	bool did_edit;
	pid_t tgid = current->tgid;
	u64 born = cos17_rkpvb_proc_born(current);
	char state = cos17_rkpvb_tgid_state(tgid, born, NULL);

	if (!state || !cos17_rkpvb_is_app_uid(current_uid()))
		return;
	if (state != 'Y') {
		if (!cos17_rkpvb_cmdline_matches())
			return;
		cos17_rkpvb_set_tgid_state(tgid, born, 'Y');
	}

	obj = regs->regs[0];
	if (cos17_rkpvb_peek_user(&st, obj, sizeof(st)))
		return;
	if (st.length <= 0 || st.length > (int)sizeof(kbuf) || !st.data)
		return;
	if (cos17_rkpvb_peek_user(kbuf, st.data, (size_t)st.length))
		return;

	newlen = cos17_rkpvb_patch_vb(kbuf, st.length, &did_edit);
	if (!did_edit)
		return;

	if (cos17_rkpvb_poke_user(st.data, kbuf, (size_t)newlen))
		return;
	if (newlen != st.length) {
		int nl = newlen;

		cos17_rkpvb_poke_user(obj, &nl, sizeof(nl));
	}
}

static void cos17_rkpvb_bp_handler(struct perf_event *bp,
				   struct perf_sample_data *data,
				   struct pt_regs *regs)
{
	cos17_rkpvb_patch_hit(regs);
	cos17_rkpvb_step_over(regs);
}

/* ---- ELF64 dynamic symbol VA resolver (process context) ---- */
struct cos17_rkpvb_load {
	u64 va;
	u64 off;
	u64 sz;
};

static DEFINE_MUTEX(cos17_rkpvb_resolve_lock);
static bool cos17_rkpvb_cache_valid;
static struct super_block *cos17_rkpvb_cache_sb;
static dev_t cos17_rkpvb_cache_dev;
static unsigned long cos17_rkpvb_cache_ino;
static loff_t cos17_rkpvb_cache_size;
static struct timespec64 cos17_rkpvb_cache_mtime;
static unsigned long cos17_rkpvb_cache_delta;

static bool cos17_rkpvb_ends_with_lib(const char *path, const char *name)
{
	size_t lp = strlen(path);
	size_t ln = strlen(name);

	if (ln + 1 > lp)
		return false;
	return path[lp - ln - 1] == '/' && !strcmp(path + lp - ln, name);
}

static struct file *cos17_rkpvb_find_lib(struct mm_struct *mm,
					 const char *name,
					 unsigned long *out_base)
{
	struct vm_area_struct *vma;
	struct file *cand = NULL;
	struct file *best = NULL;
	unsigned long base = 0;
	bool have_apex = false;
	char *buf;

	buf = kmalloc(512, GFP_KERNEL);
	if (!buf)
		return NULL;

	mmap_read_lock(mm);
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
		char *p;
		bool is_apex;

		if (!vma->vm_file || vma->vm_pgoff != 0)
			continue;
		p = d_path(&vma->vm_file->f_path, buf, 512);
		if (IS_ERR(p))
			continue;
		if (!cos17_rkpvb_ends_with_lib(p, name))
			continue;
		if (cand && have_apex)
			continue;
		is_apex = strstr(p, "conscrypt") != NULL;
		if (!cand || (!have_apex && is_apex)) {
			cand = vma->vm_file;
			base = vma->vm_start;
			have_apex = is_apex;
		}
		}
	}
	if (cand) {
		best = get_file(cand);
		*out_base = base;
	}
	mmap_read_unlock(mm);

	kfree(buf);
	return best;
}

static int cos17_rkpvb_read_at(struct file *f, void *buf, size_t n, u64 off)
{
	loff_t pos = (loff_t)off;
	ssize_t r;

	if (pos < 0)
		return -EINVAL;
	r = kernel_read(f, buf, n, &pos);
	return (r == (ssize_t)n) ? 0 : -EIO;
}

static bool cos17_rkpvb_vaddr_to_off(const struct cos17_rkpvb_load *loads,
				     int nload, u64 va, u64 *out_off)
{
	int i;

	for (i = 0; i < nload; i++) {
		if (va >= loads[i].va && (va - loads[i].va) < loads[i].sz) {
			*out_off = loads[i].off + (va - loads[i].va);
			return true;
		}
	}
	return false;
}

static u64 cos17_rkpvb_gnu_hash_nsyms(struct file *f, u64 gh_off, u64 fsize)
{
	u32 gh[4];
	u32 *buckets = NULL;
	u64 buckets_off, chains_off, max_b = 0, idx;
	u32 i;

	if (gh_off > fsize || fsize - gh_off < sizeof(gh))
		return 0;
	if (cos17_rkpvb_read_at(f, gh, sizeof(gh), gh_off))
		return 0;
	if (!gh[0] || gh[0] > 65536 || gh[2] > 65536)
		return 0;

	buckets_off = gh_off + sizeof(gh) + (u64)gh[2] * sizeof(u64);
	if (buckets_off > fsize || fsize - buckets_off < (u64)gh[0] * sizeof(u32))
		return 0;
	buckets = kvmalloc_array(gh[0], sizeof(u32), GFP_KERNEL);
	if (!buckets)
		return 0;
	if (cos17_rkpvb_read_at(f, buckets, (size_t)gh[0] * sizeof(u32), buckets_off)) {
		kvfree(buckets);
		return 0;
	}
	for (i = 0; i < gh[0]; i++) {
		if (buckets[i] > max_b)
			max_b = buckets[i];
	}
	kvfree(buckets);

	if (max_b < gh[1] || max_b >= COS17_RKPVB_MAX_SYMS)
		return 0;

	chains_off = buckets_off + (u64)gh[0] * sizeof(u32);
	idx = max_b;
	while (idx < COS17_RKPVB_MAX_SYMS) {
		u32 chain = 0;
		u64 coff = chains_off + (idx - gh[1]) * sizeof(u32);

		if (coff > fsize || fsize - coff < sizeof(u32))
			return 0;
		if (cos17_rkpvb_read_at(f, &chain, sizeof(chain), coff))
			return 0;
		if (chain & 1U)
			return idx + 1;
		idx++;
	}
	return 0;
}

static int cos17_rkpvb_elf_sym_delta(struct file *f, const char *sym,
				     unsigned long *out_delta)
{
	Elf64_Ehdr eh;
	Elf64_Phdr *ph = NULL;
	Elf64_Dyn *dyns = NULL;
	struct cos17_rkpvb_load loads[COS17_RKPVB_MAX_LOADS];
	unsigned char *symbuf = NULL;
	char *strbuf = NULL;
	u64 fsize, min_vaddr = ~0ULL;
	u64 dyn_off = 0, dyn_filesz = 0;
	u64 symtab_va = 0, strtab_va = 0, strsz = 0, syment = sizeof(Elf64_Sym);
	u64 hash_va = 0, gnu_hash_va = 0;
	u64 symtab_off = 0, strtab_off = 0, nsyms = 0, symtab_sz;
	int nload = 0, rc = -ENOENT;
	u64 i;

	fsize = (u64)i_size_read(file_inode(f));
	if (fsize <= sizeof(eh))
		return -EINVAL;
	if (cos17_rkpvb_read_at(f, &eh, sizeof(eh), 0))
		return -EIO;
	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh.e_ident[EI_DATA] != ELFDATA2LSB ||
	    eh.e_phentsize != sizeof(Elf64_Phdr) ||
	    !eh.e_phnum || eh.e_phnum > 64)
		return -EINVAL;
	if (eh.e_phoff > fsize ||
	    fsize - eh.e_phoff < (u64)eh.e_phnum * sizeof(Elf64_Phdr))
		return -EINVAL;

	ph = kcalloc(eh.e_phnum, sizeof(Elf64_Phdr), GFP_KERNEL);
	if (!ph)
		return -ENOMEM;
	if (cos17_rkpvb_read_at(f, ph, (size_t)eh.e_phnum * sizeof(Elf64_Phdr), eh.e_phoff))
		goto out;

	for (i = 0; i < eh.e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD) {
			if (ph[i].p_vaddr < min_vaddr)
				min_vaddr = ph[i].p_vaddr;
			if (nload < COS17_RKPVB_MAX_LOADS) {
				loads[nload].va = ph[i].p_vaddr;
				loads[nload].off = ph[i].p_offset;
				loads[nload].sz = ph[i].p_filesz;
				nload++;
			}
		} else if (ph[i].p_type == PT_DYNAMIC) {
			dyn_off = ph[i].p_offset;
			dyn_filesz = ph[i].p_filesz;
		}
	}
	if (!dyn_off || !dyn_filesz || dyn_filesz > (1UL << 20) ||
	    dyn_off > fsize || fsize - dyn_off < dyn_filesz)
		goto out;

	dyns = kvmalloc((size_t)dyn_filesz, GFP_KERNEL);
	if (!dyns) {
		rc = -ENOMEM;
		goto out;
	}
	if (cos17_rkpvb_read_at(f, dyns, (size_t)dyn_filesz, dyn_off))
		goto out;

	for (i = 0; i < dyn_filesz / sizeof(Elf64_Dyn); i++) {
		if (dyns[i].d_tag == DT_NULL)
			break;
		switch (dyns[i].d_tag) {
		case DT_SYMTAB:
			symtab_va = dyns[i].d_un.d_ptr;
			break;
		case DT_STRTAB:
			strtab_va = dyns[i].d_un.d_ptr;
			break;
		case DT_STRSZ:
			strsz = dyns[i].d_un.d_val;
			break;
		case DT_SYMENT:
			syment = dyns[i].d_un.d_val;
			break;
		case DT_HASH:
			hash_va = dyns[i].d_un.d_ptr;
			break;
		case DT_GNU_HASH:
			gnu_hash_va = dyns[i].d_un.d_ptr;
			break;
		}
	}

	if (!symtab_va || !strtab_va || !strsz ||
	    strsz > COS17_RKPVB_MAX_TABLE_BYTES ||
	    syment != sizeof(Elf64_Sym))
		goto out;
	if (!cos17_rkpvb_vaddr_to_off(loads, nload, symtab_va, &symtab_off) ||
	    !cos17_rkpvb_vaddr_to_off(loads, nload, strtab_va, &strtab_off))
		goto out;

	if (hash_va) {
		u64 hoff;
		u32 hhdr[2];

		if (cos17_rkpvb_vaddr_to_off(loads, nload, hash_va, &hoff) &&
		    hoff <= fsize && fsize - hoff >= sizeof(hhdr) &&
		    !cos17_rkpvb_read_at(f, hhdr, sizeof(hhdr), hoff))
			nsyms = hhdr[1];
	}
	if (!nsyms && gnu_hash_va) {
		u64 ghoff;

		if (cos17_rkpvb_vaddr_to_off(loads, nload, gnu_hash_va, &ghoff))
			nsyms = cos17_rkpvb_gnu_hash_nsyms(f, ghoff, fsize);
	}
	if (!nsyms && strtab_va > symtab_va)
		nsyms = (strtab_va - symtab_va) / syment;
	if (!nsyms || nsyms > COS17_RKPVB_MAX_SYMS)
		goto out;

	symtab_sz = nsyms * syment;
	if (symtab_sz > COS17_RKPVB_MAX_TABLE_BYTES ||
	    symtab_off > fsize || fsize - symtab_off < symtab_sz ||
	    strtab_off > fsize || fsize - strtab_off < strsz)
		goto out;

	symbuf = kvmalloc((size_t)symtab_sz, GFP_KERNEL);
	strbuf = kvmalloc((size_t)strsz + 1, GFP_KERNEL);
	if (!symbuf || !strbuf) {
		rc = -ENOMEM;
		goto out;
	}
	if (cos17_rkpvb_read_at(f, symbuf, (size_t)symtab_sz, symtab_off) ||
	    cos17_rkpvb_read_at(f, strbuf, (size_t)strsz, strtab_off))
		goto out;
	strbuf[strsz] = '\0';

	for (i = 0; i < nsyms; i++) {
		const Elf64_Sym *s = (const Elf64_Sym *)(symbuf + i * syment);

		if (!s->st_name || !s->st_value || s->st_name >= strsz)
			continue;
		if (!strcmp(strbuf + s->st_name, sym)) {
			u64 bias = (min_vaddr == ~0ULL) ? 0 : min_vaddr;

			if (s->st_value < bias)
				break;
			*out_delta = (unsigned long)(s->st_value - bias);
			rc = 0;
			break;
		}
	}

out:
	kvfree(strbuf);
	kvfree(symbuf);
	kvfree(dyns);
	kfree(ph);
	return rc;
}

static unsigned long cos17_rkpvb_resolve_va(struct mm_struct *mm)
{
	static const char * const lib_names[] = {
		"libcrypto.so",
		"libjavacrypto.so",
	};
	size_t h;

	for (h = 0; h < ARRAY_SIZE(lib_names); h++) {
		struct file *f;
		struct inode *ino;
		struct timespec64 mtime;
		unsigned long base = 0, delta = 0, va;
		bool ok = false;

		f = cos17_rkpvb_find_lib(mm, lib_names[h], &base);
		if (!f)
			continue;

		ino = file_inode(f);
		mtime = inode_get_mtime(ino);

		mutex_lock(&cos17_rkpvb_resolve_lock);
		if (cos17_rkpvb_cache_valid &&
		    cos17_rkpvb_cache_sb == ino->i_sb &&
		    cos17_rkpvb_cache_dev == (ino->i_sb ? ino->i_sb->s_dev : 0) &&
		    cos17_rkpvb_cache_ino == ino->i_ino &&
		    cos17_rkpvb_cache_size == i_size_read(ino) &&
		    timespec64_equal(&cos17_rkpvb_cache_mtime, &mtime)) {
			delta = cos17_rkpvb_cache_delta;
			ok = true;
		} else if (!cos17_rkpvb_elf_sym_delta(f, cos17_rkpvb_target_sym, &delta)) {
			cos17_rkpvb_cache_sb = ino->i_sb;
			cos17_rkpvb_cache_dev = ino->i_sb ? ino->i_sb->s_dev : 0;
			cos17_rkpvb_cache_ino = ino->i_ino;
			cos17_rkpvb_cache_size = i_size_read(ino);
			cos17_rkpvb_cache_mtime = mtime;
			cos17_rkpvb_cache_delta = delta;
			cos17_rkpvb_cache_valid = true;
			ok = true;
		}
		mutex_unlock(&cos17_rkpvb_resolve_lock);
		fput(f);

		if (ok) {
			va = base + delta;
			if ((va & 3UL) == 0 && cos17_rkpvb_user_range_ok(va, 4))
				return va;
		}
	}
	return 0;
}

/* ---- per-task hardware breakpoint arming & dead-task reaping ---- */
struct cos17_rkpvb_armed {
	struct list_head node;
	struct perf_event *bp;
	struct task_struct *task;
};

static LIST_HEAD(cos17_rkpvb_armed_list);
static DEFINE_MUTEX(cos17_rkpvb_armed_lock);
static int cos17_rkpvb_armed_count;

static void cos17_rkpvb_reap_work_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(cos17_rkpvb_reap_work, cos17_rkpvb_reap_work_fn);

static void cos17_rkpvb_arm_free_locked(struct cos17_rkpvb_armed *a)
{
	list_del(&a->node);
	if (cos17_rkpvb_armed_count > 0)
		cos17_rkpvb_armed_count--;
	if (a->bp)
		unregister_hw_breakpoint(a->bp);
	put_task_struct(a->task);
	kfree(a);
}

static void cos17_rkpvb_reap_dead(void)
{
	struct cos17_rkpvb_armed *a, *tmp;

	list_for_each_entry_safe(a, tmp, &cos17_rkpvb_armed_list, node) {
		if (a->task->exit_state || !pid_alive(a->task))
			cos17_rkpvb_arm_free_locked(a);
	}
}

static void cos17_rkpvb_reap_work_fn(struct work_struct *work)
{
	bool more;

	mutex_lock(&cos17_rkpvb_armed_lock);
	cos17_rkpvb_reap_dead();
	more = cos17_rkpvb_armed_count > 0;
	mutex_unlock(&cos17_rkpvb_armed_lock);

	if (more)
		schedule_delayed_work(&cos17_rkpvb_reap_work,
				      COS17_RKPVB_REAP_DELAY);
}

static bool cos17_rkpvb_is_armed_locked(struct task_struct *task)
{
	struct cos17_rkpvb_armed *it;

	list_for_each_entry(it, &cos17_rkpvb_armed_list, node) {
		if (it->task == task)
			return true;
	}
	return false;
}

static void cos17_rkpvb_arm_task(struct task_struct *task, unsigned long va)
{
	struct perf_event_attr attr;
	struct cos17_rkpvb_armed *a;
	struct perf_event *bp;
	bool keep = false;

	if (!va || (task->flags & PF_EXITING))
		return;

	mutex_lock(&cos17_rkpvb_armed_lock);
	cos17_rkpvb_reap_dead();
	if (cos17_rkpvb_is_armed_locked(task) ||
	    cos17_rkpvb_armed_count >= COS17_RKPVB_MAX_ARMED) {
		mutex_unlock(&cos17_rkpvb_armed_lock);
		return;
	}
	mutex_unlock(&cos17_rkpvb_armed_lock);

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return;

	hw_breakpoint_init(&attr);
	attr.bp_addr = va;
	attr.bp_len = HW_BREAKPOINT_LEN_4;
	attr.bp_type = HW_BREAKPOINT_X;

	bp = register_user_hw_breakpoint(&attr, cos17_rkpvb_bp_handler, NULL, task);
	if (IS_ERR_OR_NULL(bp)) {
		kfree(a);
		return;
	}

	get_task_struct(task);
	a->bp = bp;
	a->task = task;

	mutex_lock(&cos17_rkpvb_armed_lock);
	if (!cos17_rkpvb_is_armed_locked(task) &&
	    cos17_rkpvb_armed_count < COS17_RKPVB_MAX_ARMED) {
		list_add(&a->node, &cos17_rkpvb_armed_list);
		cos17_rkpvb_armed_count++;
		keep = true;
	}
	mutex_unlock(&cos17_rkpvb_armed_lock);

	if (keep) {
		schedule_delayed_work(&cos17_rkpvb_reap_work,
				      COS17_RKPVB_REAP_DELAY);
	} else {
		unregister_hw_breakpoint(bp);
		put_task_struct(task);
		kfree(a);
	}
}

static void cos17_rkpvb_arm_tw(struct callback_head *head)
{
	unsigned long va = 0;
	u64 born;

	if (current->flags & PF_EXITING)
		goto out;

	born = cos17_rkpvb_proc_born(current);
	cos17_rkpvb_tgid_state(current->tgid, born, &va);
	if (!va) {
		struct mm_struct *mm = get_task_mm(current);

		if (mm) {
			va = cos17_rkpvb_resolve_va(mm);
			mmput(mm);
		}
		if (va)
			cos17_rkpvb_set_tgid_va(current->tgid, born, va);
	}
	if (!va)
		goto out;

	cos17_rkpvb_arm_task(current, va);

	if (current->pid == current->tgid) {
		struct task_struct **siblings;

		siblings = kcalloc(COS17_RKPVB_SCAN_MAX, sizeof(*siblings), GFP_KERNEL);
		if (siblings) {
			struct task_struct *t;
			int n = 0, i;

			rcu_read_lock();
			for_each_thread(current, t) {
				if (t == current)
					continue;
				if (n >= COS17_RKPVB_SCAN_MAX)
					break;
				if (!refcount_inc_not_zero(&t->usage))
					continue;
				siblings[n++] = t;
			}
			rcu_read_unlock();

			for (i = 0; i < n; i++) {
				if (!(siblings[i]->flags & PF_EXITING))
					cos17_rkpvb_arm_task(siblings[i], va);
				put_task_struct(siblings[i]);
			}
			kfree(siblings);
		}
	}

out:
	kfree(head);
}

static void cos17_rkpvb_queue_arm(struct task_struct *task)
{
	struct callback_head *tw;

	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	init_task_work(tw, cos17_rkpvb_arm_tw);
	if (task_work_add(task, tw, TWA_RESUME))
		kfree(tw);
}

/* ---- tracepoints (atomic context) ---- */
static struct tracepoint *cos17_rkpvb_tp_rename_ptr;
static struct tracepoint *cos17_rkpvb_tp_fork_ptr;

static void cos17_rkpvb_tp_find(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "task_rename"))
		cos17_rkpvb_tp_rename_ptr = tp;
	else if (!strcmp(tp->name, "sched_process_fork"))
		cos17_rkpvb_tp_fork_ptr = tp;
}

static void cos17_rkpvb_tp_rename(void *data, struct task_struct *task,
				  const char *comm)
{
	char cbuf[TASK_COMM_LEN];
	unsigned long va = 0;
	u64 born;
	char state;

	if (task != current || current->in_execve)
		return;
	if (!cos17_rkpvb_is_app_uid(current_uid()))
		return;
	if (strscpy(cbuf, comm, sizeof(cbuf)) < 0)
		cbuf[sizeof(cbuf) - 1] = '\0';
	if (!cos17_rkpvb_comm_match(cbuf))
		return;

	born = cos17_rkpvb_proc_born(current);
	state = cos17_rkpvb_tgid_state(current->tgid, born, &va);
	if (state && va)
		return;

	cos17_rkpvb_set_tgid_state(current->tgid, born, 'U');
	cos17_rkpvb_queue_arm(current);
}

static void cos17_rkpvb_tp_fork(void *data, struct task_struct *parent,
				struct task_struct *child)
{
	if (child->tgid == child->pid)
		return;
	if (cos17_rkpvb_tgid_state(child->tgid, cos17_rkpvb_proc_born(child), NULL))
		cos17_rkpvb_queue_arm(child);
}

static int __init cos17_rkpvb_init(void)
{
	int ret;

	for_each_kernel_tracepoint(cos17_rkpvb_tp_find, NULL);
	if (!cos17_rkpvb_tp_rename_ptr || !cos17_rkpvb_tp_fork_ptr)
		return 0;

	ret = tracepoint_probe_register(cos17_rkpvb_tp_rename_ptr,
					(void *)cos17_rkpvb_tp_rename, NULL);
	if (ret)
		return 0;

	ret = tracepoint_probe_register(cos17_rkpvb_tp_fork_ptr,
					(void *)cos17_rkpvb_tp_fork, NULL);
	if (ret) {
		tracepoint_probe_unregister(cos17_rkpvb_tp_rename_ptr,
					    (void *)cos17_rkpvb_tp_rename, NULL);
		return 0;
	}
	return 0;
}
late_initcall(cos17_rkpvb_init);

#endif /* CONFIG_ARM64 && CONFIG_HAVE_HW_BREAKPOINT && CONFIG_TRACEPOINTS */
