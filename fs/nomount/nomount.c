#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/cred.h>
#include <linux/xattr.h>
#include <linux/module.h>
#include "nomount.h"

/*** Helpers ***/

static __always_inline int nm_want_write_trylock(struct vfsmount *m)
{
    int ret;

    if (!sb_start_write_trylock(m->mnt_sb))
        return -EBUSY;
    ret = mnt_get_write_access(m);
    if (ret)
        sb_end_write(m->mnt_sb);
    return ret;
}

static __always_inline bool nm_is_uid_blocked(uid_t target_uid)
{
    struct nm_uid_array *arr;

    if (likely(!nm_uid_check_live()))
        return false;

    if (unlikely(READ_ONCE(nm_block_isolated_uids))) {
        uid_t app_id = target_uid % 100000U;
        if (app_id >= 90000U && app_id <= 99999U) return true;
    }

    if (likely(!rcu_access_pointer(nm_uids)))
        return false;

    rcu_guard();
    if ((arr = rcu_dereference(nm_uids)) && nm_uid_bloom_test(arr, target_uid)) {
        for (int i = 0; i < arr->count; i++) {
            if (arr->uids[i] == target_uid)
                return true;
        }
    }
    return false;
}

static __always_inline bool nm_child_matches(struct nm_leaf *leaf, const char *name, size_t len)
{
    if (unlikely(!len || leaf->child_len != len)) return false;
    const char *child_name = nm_get_child_name(leaf);
    return child_name[0] == name[0] && child_name[len - 1] == name[len - 1] && !memcmp(child_name, name, len);
}

static __always_inline u32 nm_child_frag(u32 hash)
{
    return (hash >> 16) & 0xFFFF;
}

static bool nm_rules_overlap(const struct nm_rule *a, const struct nm_rule *b)
{
    unsigned int lo = max(a->target_uid, b->target_uid), hi = min(a->uid_end, b->uid_end);
    if (lo > hi) return false;
    if (a->deny_start > b->deny_start) swap(a, b);
    if (a->deny_start && a->deny_start <= lo && lo <= a->deny_end) {
        if (a->deny_end >= hi) return false;
        lo = a->deny_end + 1;
    }
    return !(b->deny_start && b->deny_start <= lo && b->deny_end >= hi);
}

static struct nm_rule *nm_select_rule(struct nm_leaf *leaf, unsigned int uid)
{
    struct nm_rule_array *arr = rcu_dereference_check(leaf->rules, lockdep_is_held(&nm_mutex));
    struct nm_rule *fallback = NULL;
    if (!arr) return NULL;
    if (!arr->uid_count) return arr->rules;

    struct nm_rule *r = arr->rules, *end = r + arr->count;
    if (arr->uid_count != arr->count) fallback = r++;
    while (r < end) {
        if (r->target_uid > uid) break;
        if (uid <= r->uid_end) {
            if (r->deny_start && uid >= r->deny_start && uid <= r->deny_end) { r++; continue; }
            return r;
        }
        r++;
    }
    return fallback;
}

static inline u32 nm_name_hash(const char *name, size_t len)
{
    return full_name_hash((const void *)(unsigned long)nm_name_salt, name, len);
}

static struct nm_leaf *nm_find_leaf_in_dir(struct nm_dir_node *dir_node, const char *name, size_t len)
{
    struct nm_child_array *children;
    struct nm_child *entries;
    u32 hash, bucket, i;

    if (!dir_node || !(children = rcu_dereference_check(dir_node->children, lockdep_is_held(&nm_mutex))))
        return NULL;
    hash = nm_name_hash(name, len);
    if (!nm_child_bloom_maybe(children, hash))
        return NULL;
    entries = nm_entries(children);
    if (!children->bucket_slots) {
        for (i = 0; i < children->count; i++)
            if (entries[i].hash == hash && nm_child_matches(entries[i].leaf, name, len))
                return entries[i].leaf;
        return NULL;
    }
    bucket = nm_child_bucket(children, hash);
    for (i = children->starts[bucket]; i < children->starts[bucket + 1]; i++)
        if (entries[i].hash == hash && nm_child_matches(entries[i].leaf, name, len))
            return entries[i].leaf;
    return NULL;
}

static bool nm_backing_gone(struct dentry *d)
{
    struct inode *inode = READ_ONCE(d->d_inode);
    return !inode || inode->i_nlink == 0;
}

static bool nm_resolve_rule_from_leaf(struct nm_leaf *leaf, uid_t fsuid, struct nm_rule_info *out)
{
    struct nm_rule *rule = nm_select_rule(leaf, fsuid);
    if (!rule) return false;

    out->flags = rule->flags;
    out->v_ino = leaf->v_ino;
    out->r_path = rule->r_path;
    out->this_dir = (rule->flags & NM_FLAG_IS_DIR) ? leaf->this_dir : NULL;
    out->key = (unsigned long)(out->this_dir ? (void *)out->this_dir : (void *)leaf);
    out->leaf = (rule->flags & (NM_FLAG_IS_DIR | NM_FLAG_WHITEOUT)) ? NULL : leaf;
    if (out->leaf) atomic_inc(&out->leaf->refs);
    if (out->r_path.dentry) path_get(&out->r_path);
    if (out->this_dir) atomic_inc(&out->this_dir->refs);
    return true;
}

static void nm_reclaim(struct work_struct *work);
static DECLARE_WORK(nm_reclaim_work, nm_reclaim);

static int nm_rebind_path(struct nm_rule_info *rule_info)
{
    struct dentry *dentry = rule_info->r_path.dentry;
    struct inode *old_inode = d_backing_inode(dentry), *new_inode;
    struct name_snapshot snap;
    struct dentry *parent, *new;

    if (!old_inode) return -ENOENT;
    if (!nm_backing_gone(dentry)) return 0;

    parent = dget_parent(dentry);
    take_dentry_name_snapshot(&snap, dentry);
    new = nm_lookup_one_len_unlocked(snap.name.name, parent, snap.name.len);
    release_dentry_name_snapshot(&snap);
    dput(parent);
    if (IS_ERR(new)) return PTR_ERR(new);

    new_inode = d_backing_inode(new);
    if (!d_is_positive(new) || new->d_sb != dentry->d_sb || !new_inode || nm_inode_is_virtual(new_inode) || d_mountpoint(new) || ((new_inode->i_mode ^ old_inode->i_mode) & S_IFMT)) {
        dput(new);
        return -ENOENT;
    }

    dput(rule_info->r_path.dentry);
    rule_info->r_path.dentry = new;
    return 0;
}

static void nm_dir_rcu_free(struct rcu_head *head)
{
    struct nm_dir_node *dir = container_of(head, struct nm_dir_node, rcu);
    kfree(rcu_dereference_raw(dir->children));
    kfree(dir);
}

static void nm_dir_put(struct nm_dir_node *dir_node)
{
    if (!dir_node || !atomic_dec_and_test(&dir_node->refs))
        return;

    if (dir_node->pinned_dentry) {
        unsigned long flags;
        spin_lock_irqsave(&nm_reclaim_lock, flags);
        dir_node->next_reclaim = nm_retired_dirs;
        nm_retired_dirs = dir_node;
        spin_unlock_irqrestore(&nm_reclaim_lock, flags);
        schedule_work(&nm_reclaim_work);
    } else {
        call_rcu(&dir_node->rcu, nm_dir_rcu_free);
    }
}

static inline void nm_destroy_virtual_inode(struct inode *inode)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);
    if (!info) return;

    WRITE_ONCE(inode->i_private, NULL);
    if (inode->i_op == &nm_file_iops) nm_leaf_put(info->leaf);
    else nm_dir_put(info->dir_node);
    if (info->r_path.dentry) path_put(&info->r_path);
    kfree_rcu(info, rcu);
}

static inline void nm_destroy_hijacked_inode(struct inode *inode)
{
    struct nm_dir_ops *ops = nm_get_nm_iop(smp_load_acquire(&inode->i_op));
    struct nm_dir_node *node;

    if (!ops && !(ops = nm_get_nm_fop(smp_load_acquire(&inode->i_fop)))) return;
    if (!(node = xchg(&ops->dir_node, NULL))) return;

    if (inode->i_op == &ops->fake_iop) smp_store_release(&inode->i_op, ops->orig_iop);
    if (inode->i_fop == &ops->fake_fop) smp_store_release(&inode->i_fop, ops->orig_fop);
    nm_dir_put(node);
    kfree_rcu(ops, rcu);
}

struct nm_proxy_ctx {
    struct dir_context ctx;
    struct dir_context *orig_ctx;
    struct nm_dir_node *dir_node;
    uid_t fsuid;
    bool emitted;
    bool native_view;
};

static bool nm_rule_needs_readdir(struct nm_leaf *leaf, struct nm_rule *rule)
{
    struct inode *r_inode;

    if (!leaf->native_file || rule->flags || !rule->r_path.dentry)
        return true;
    r_inode = d_backing_inode(rule->r_path.dentry);
    return !r_inode || !S_ISREG(r_inode->i_mode);
}

static NM_ACTOR_RET nm_actor_proxy(struct dir_context *ctx, const char *name, int namelen, loff_t offset, u64 ino, unsigned int d_type)
{
    struct nm_proxy_ctx *proxy = container_of(ctx, struct nm_proxy_ctx, ctx);
    struct dir_context *orig_ctx = proxy->orig_ctx;
    NM_ACTOR_RET ret;

    if (likely(namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.')))) {
        rcu_guard();
        struct nm_leaf *leaf = nm_find_leaf_in_dir(proxy->dir_node, name, namelen);
        struct nm_rule *rule = leaf ? nm_select_rule(leaf, proxy->fsuid) : NULL;
        if (unlikely(rule && (!proxy->native_view || nm_rule_needs_readdir(leaf, rule)))) {
            proxy->ctx.pos = offset;
            return NM_ACTOR_CONTINUE;
        }
    }

    orig_ctx->pos = proxy->ctx.pos;
    ret = orig_ctx->actor(orig_ctx, name, namelen, offset, ino, d_type);
    proxy->ctx.pos = orig_ctx->pos;
    proxy->emitted = true;

    return ret;
}

static inline unsigned char nm_mode_to_dtype(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:  return DT_REG;
	case S_IFDIR:  return DT_DIR;
	case S_IFLNK:  return DT_LNK;
	case S_IFCHR:  return DT_CHR;
	case S_IFBLK:  return DT_BLK;
	case S_IFIFO:  return DT_FIFO;
	case S_IFSOCK: return DT_SOCK;
	default:       return DT_UNKNOWN;
	}
}

static inline void nm_emit_virtual_children(struct dir_context *ctx, struct nm_dir_node *dir_node, uid_t fsuid, bool native_view)
{
	if (!dir_node) return;

	u32 index = 0;
	if (nm_is_virtual_pos(ctx->pos)) {
		index = nm_unpack_pos(ctx->pos);
		u32 frag = nm_unpack_frag(ctx->pos);
		if (frag) {
			rcu_guard();
			struct nm_child_array *array = rcu_dereference(dir_node->children);
			if (array) {
				if (index >= (u32)array->count || nm_child_frag(nm_entries(array)[index].hash) != frag) {
					for (u32 i = index; i < (u32)array->count; i++)
						if (nm_child_frag(nm_entries(array)[i].hash) == frag) { index = i; break; }
				}
			}
		}
	}

	for (u32 id = index; ; id++) {
		char name_buf[NAME_MAX + 1];
		int name_len = 0;
		unsigned long v_ino = 0;
		unsigned char d_type = 0;
		bool do_emit = false, has_more = false;
		u32 cur_frag = 0, next_frag = 0;

		rcu_read_lock();
		struct nm_child_array *array = rcu_dereference(dir_node->children);
		if (array && id < (u32)array->count) {
			struct nm_leaf *leaf = nm_entries(array)[id].leaf;
			struct nm_rule *rule = nm_select_rule(leaf, fsuid);
			cur_frag = nm_child_frag(nm_entries(array)[id].hash);
			has_more = true;
			if (rule && !(rule->flags & NM_FLAG_WHITEOUT) && (!native_view || nm_rule_needs_readdir(leaf, rule))) {
				name_len = leaf->child_len;
				if (likely(name_len <= NAME_MAX)) {
					struct inode *r_inode = rule->r_path.dentry ? d_backing_inode(rule->r_path.dentry) : NULL;
					memcpy(name_buf, nm_get_child_name(leaf), name_len);
					v_ino = leaf->v_ino;
					d_type = r_inode ? nm_mode_to_dtype(r_inode->i_mode) : DT_DIR;
					do_emit = true;
				}
			}
			if (id + 1 < (u32)array->count) next_frag = nm_child_frag(nm_entries(array)[id + 1].hash);
		}
		rcu_read_unlock();
		if (!has_more) break;

		ctx->pos = nm_pack_pos(id, cur_frag);
		if (do_emit && !dir_emit(ctx, name_buf, name_len, v_ino, d_type)) break;
		ctx->pos = nm_pack_pos(id + 1, next_frag);
	}
}

static inline umode_t nm_visible_mode(umode_t mode) { return mode & ~(S_ISUID | S_ISGID); }

static void nm_init_prealloc_inode(struct inode *inode, struct nm_inode_info *info, unsigned long v_ino)
{
    struct inode *r_inode = info->r_path.dentry ? d_backing_inode(info->r_path.dentry) : NULL;

    inode->i_ino = v_ino;
    inode->i_private = info;
    inode->i_mode   = r_inode ? nm_visible_mode(r_inode->i_mode) : (S_IFDIR | 0755);
    inode->i_size   = r_inode ? i_size_read(r_inode) : 4096;
    inode->i_blocks = r_inode ? r_inode->i_blocks  : 8;
    inode->i_uid    = r_inode ? r_inode->i_uid     : GLOBAL_ROOT_UID;
    inode->i_gid    = r_inode ? r_inode->i_gid     : GLOBAL_ROOT_GID;
    inode->i_op     = (r_inode && !S_ISDIR(r_inode->i_mode)) ? &nm_file_iops : &nm_dir_iops;

    if (r_inode && !S_ISDIR(r_inode->i_mode))
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
        inode->i_fop = (r_inode->i_fop && r_inode->i_fop->mmap_prepare) ? &nm_file_fops_mmap_prepare : &nm_file_fops;
#else
        inode->i_fop = &nm_file_fops;
#endif
    else
        inode->i_fop = &nm_dir_fops;

    if (inode->i_sb && nm_is_immutable_fs(inode->i_sb) && inode->i_sb->s_root)
        nm_sync_inode_times(inode, d_backing_inode(inode->i_sb->s_root));
    else if (r_inode)
        nm_sync_inode_times(inode, r_inode);
    else
        simple_inode_init_ts(inode);

    inode->i_flags |= S_NOATIME | S_NOCMTIME | S_NOSEC;
    if (!S_ISLNK(inode->i_mode)) inode->i_opflags |= IOP_NOFOLLOW;
}

static bool nm_inode_matches_attrs(struct inode *inode, struct inode *r_inode)
{
    return !r_inode || nm_inode_is_new(inode) || (inode->i_mode == nm_visible_mode(r_inode->i_mode) && uid_eq(inode->i_uid, r_inode->i_uid) && gid_eq(inode->i_gid, r_inode->i_gid));
}

static bool nm_inode_matches_binding(struct inode *inode, const struct path *path, const void *node, bool opaque)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);
    struct inode *r_inode;

    if (!info || info->node != node || !path_equal(&info->r_path, path) || (node && info->opaque != opaque))
        return false;
    r_inode = path->dentry ? d_backing_inode(path->dentry) : NULL;
    return nm_inode_matches_attrs(inode, r_inode);
}

static bool nm_binding_matches_rule(struct inode *inode, const struct nm_rule *rule)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);
    struct dentry *d;
    struct inode *r_inode;

    if (!info || info->backing_child || inode->i_op != &nm_file_iops || info->opaque)
        return false;
    d = READ_ONCE(info->r_path.dentry);
    if (!d || nm_backing_gone(d))
        return false;
    if (READ_ONCE(info->r_path.mnt) != rule->r_path.mnt)
        return false;
    if (d != rule->r_path.dentry) {
        struct dentry *rd = rule->r_path.dentry;
        struct dentry *dp, *rdp;
        const unsigned char *dn_name, *rdn_name;
        u32 dn_len, rdn_len;
        unsigned int dseq, rdseq;

        if (!rd)
            return false;
        dseq = raw_seqcount_begin(&d->d_seq);
        dp = READ_ONCE(d->d_parent);
        dn_len = READ_ONCE(d->d_name.len);
        dn_name = READ_ONCE(d->d_name.name);
        rdseq = raw_seqcount_begin(&rd->d_seq);
        rdp = READ_ONCE(rd->d_parent);
        rdn_len = READ_ONCE(rd->d_name.len);
        rdn_name = READ_ONCE(rd->d_name.name);
        if (read_seqcount_retry(&d->d_seq, dseq) ||
            read_seqcount_retry(&rd->d_seq, rdseq))
            return false;
        if (dp != rdp || dn_len != rdn_len || !dn_name || !rdn_name ||
            memcmp(dn_name, rdn_name, rdn_len))
            return false;
        if (read_seqcount_retry(&d->d_seq, dseq) ||
            read_seqcount_retry(&rd->d_seq, rdseq))
            return false;
    }
    r_inode = d_backing_inode(d);
    return nm_inode_matches_attrs(inode, r_inode);
}

static int nm_cached_inode_set(struct inode *inode, void *data) { return 0; }
static int nm_cached_inode_test(struct inode *inode, void *data)
{
    struct nm_inode_info *info = data;
    return nm_inode_is_virtual(inode) && nm_inode_matches_binding(inode, &info->r_path, info->node, info->opaque);
}

static struct dentry *nm_materialize_rule(struct inode *dir, struct dentry *dentry,
                                          struct nm_rule_info *rule_info, unsigned int flags)
{
    struct nm_inode_info probe, *info = NULL;
    struct inode *inode;
    struct dentry *res = ERR_PTR(rule_info->backing_child ? -ENOMEM : -ENODATA);

    if (rule_info->r_path.dentry) {
        int err = nm_rebind_path(rule_info);
        if (err) goto negative_dentry;
    }

    if (rule_info->flags & NM_FLAG_WHITEOUT) goto negative_dentry;
    if (flags & LOOKUP_RENAME_TARGET) { res = ERR_PTR(-EPERM); goto out; }

    probe = (struct nm_inode_info){
        .r_path = rule_info->r_path, .dir_node = rule_info->this_dir,
        .opaque = rule_info->this_dir && (rule_info->flags & NM_FLAG_OPAQUE),
        .backing_child = rule_info->backing_child,
    };
    if (rule_info->leaf) probe.leaf = rule_info->leaf;
    inode = iget5_locked(dir->i_sb, rule_info->key, nm_cached_inode_test, nm_cached_inode_set, &probe);
    if (!inode) goto out;

    if (nm_inode_is_new(inode)) {
        if (!(info = kmalloc(sizeof(*info), GFP_KERNEL))) { iget_failed(inode); goto out; }
        *info = probe;
        nm_init_prealloc_inode(inode, info, rule_info->v_ino);
        unlock_new_inode(inode);
    }
    nm_hijack_dentry_ops(dir, dentry, true);
    res = d_splice_alias(inode, dentry);
    if (info) return res;
    goto out;

negative_dentry:
    nm_hijack_dentry_ops(dir, dentry, true);
    d_add(dentry, NULL);
    res = NULL;
out:
    nm_dir_put(rule_info->this_dir);
    nm_leaf_put(rule_info->leaf);
    if (rule_info->r_path.dentry) path_put(&rule_info->r_path);
    return res;
}

/*** i_op / s_op / f_op Hijacking Hooks ***/
static struct dentry *nm_hijacked_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    const struct inode_operations *orig_iop;
    struct nm_rule_info rule_info = {0};
    struct nm_dir_ops *nm_iop = NULL;
    bool found = false, has_leaf = false;

    rcu_read_lock();
    orig_iop = rcu_dereference(dir->i_op);
    if (likely((nm_iop = nm_get_nm_iop(orig_iop)))) {
        orig_iop = nm_iop->orig_iop;
        struct nm_dir_node *dir_node = rcu_dereference(nm_iop->dir_node);
        struct nm_leaf *leaf = nm_find_leaf_in_dir(dir_node, dentry->d_name.name, dentry->d_name.len);
        has_leaf = leaf != NULL;
        if (has_leaf) {
            uid_t fsuid = current_fsuid().val;
            if (likely(!nm_is_uid_blocked(fsuid))) found = nm_resolve_rule_from_leaf(leaf, fsuid, &rule_info);
        }
    }
    rcu_read_unlock();

    if (found)
        return nm_materialize_rule(dir, dentry, &rule_info, flags);

    if (likely(orig_iop && orig_iop->lookup)) {
        if (has_leaf && !nm_is_pseudo_fs(dir->i_sb)) {
            if (orig_iop->lookup == simple_lookup) {
                if (dentry->d_name.len > NAME_MAX)
                    return ERR_PTR(-ENAMETOOLONG);
                if (!dentry->d_sb->s_d_op)
                    d_set_d_op(dentry, &simple_dentry_operations);
                nm_hijack_dentry_ops(dir, dentry, false);
                d_add(dentry, NULL);
                return NULL;
            }
            nm_hijack_dentry_ops(dir, dentry, false);
        }
        return orig_iop->lookup(dir, dentry, flags);
    }
    return ERR_PTR(-EOPNOTSUPP);
}

static int nm_iterate_view(struct file *file, struct dir_context *ctx, const struct file_operations *fop,
                           struct nm_dir_node *dir_node, bool native_view, bool opaque)
{
    struct file *real_file = native_view ? file : file->private_data;
    uid_t fsuid = current_fsuid().val;
    bool uid_blocked = nm_is_uid_blocked(fsuid);
    int res = 0;

    if (unlikely(nm_is_virtual_pos(ctx->pos)))
        goto emit_virtual;
    if ((opaque && !uid_blocked) || !real_file) {
        if (ctx->pos < 2 && !dir_emit_dots(file, ctx)) return 0;
        ctx->pos = nm_pack_pos(0, 0);
        goto emit_virtual;
    }
    if (unlikely(uid_blocked || !dir_node))
        return nm_call_iterate(real_file, ctx, fop);

    struct nm_proxy_ctx proxy_ctx = {
        .ctx.actor = nm_actor_proxy, .ctx.pos = ctx->pos, .orig_ctx = ctx,
        .dir_node = dir_node, .fsuid = fsuid, .native_view = native_view,
    };
    res = nm_call_iterate(real_file, &proxy_ctx.ctx, fop);
    ctx->pos = proxy_ctx.ctx.pos;
    if (res < 0 || proxy_ctx.emitted) return res;
    ctx->pos = nm_pack_pos(0, 0);

emit_virtual:
    if (likely(!uid_blocked))
        nm_emit_virtual_children(ctx, dir_node, fsuid, native_view);
    return res;
}

static int nm_hijacked_iterate_dir(struct file *file, struct dir_context *ctx)
{
    const struct file_operations *orig_fop;
    struct nm_dir_node *d, *dir_node = NULL;
    struct nm_dir_ops *nm_fop;
    int res;

    rcu_read_lock();
    orig_fop = rcu_dereference(file->f_op);
    if ((nm_fop = nm_get_nm_fop(orig_fop))) {
        orig_fop = nm_fop->orig_fop;
        if ((d = rcu_dereference(nm_fop->dir_node)) && rcu_access_pointer(d->children) && (READ_ONCE(d->readdir_count) || nm_is_virtual_pos(ctx->pos)) && atomic_inc_not_zero(&d->refs))
            dir_node = d;
    }
    rcu_read_unlock();

    if (unlikely(!orig_fop || !dir_node))
        return orig_fop ? nm_call_iterate(file, ctx, orig_fop) : -ENOTDIR;
    res = nm_iterate_view(file, ctx, orig_fop, dir_node, true, false);
    nm_dir_put(dir_node);
    return res;
}

static int nm_hijacked_unlink(struct inode *dir, struct dentry *dentry)
{
    const struct inode_operations *orig_iop;
    struct nm_dir_ops *nm_iop = NULL;
    struct nm_dir_node *dir_node = NULL;
    struct nm_leaf *leaf;
    struct nm_rule *rule;
    struct inode *inode = d_inode(dentry);
    uid_t fsuid = current_fsuid().val;
    int ret;

    if (unlikely(!inode))
        return -ENOENT;

    rcu_read_lock();
    orig_iop = rcu_dereference(dir->i_op);
    if ((nm_iop = nm_get_nm_iop(orig_iop))) {
        struct nm_dir_node *d = rcu_dereference(nm_iop->dir_node);
        orig_iop = nm_iop->orig_iop;
        if (d && atomic_inc_not_zero(&d->refs))
            dir_node = d;
    }
    rcu_read_unlock();

    if (unlikely(!dir_node || !nm_inode_is_virtual(inode) || nm_is_uid_blocked(fsuid))) {
        nm_dir_put(dir_node);
        goto do_real_unlink;
    }

    if (!mutex_trylock(&nm_mutex)) {
        nm_dir_put(dir_node);
        return -EBUSY;
    }
    leaf = nm_find_leaf_in_dir(dir_node, dentry->d_name.name, dentry->d_name.len);
    if (unlikely(!leaf || !(rule = nm_select_rule(leaf, fsuid)) || (!rule->target_uid && !rule->uid_end))) {
        mutex_unlock(&nm_mutex);
        nm_dir_put(dir_node);
        goto do_real_unlink;
    }
    if (!ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN) &&
        (rule->target_uid != fsuid || rule->uid_end != fsuid)) {
        mutex_unlock(&nm_mutex);
        nm_dir_put(dir_node);
        return -EPERM;
    }

    ret = nm_del_rule_locked(leaf->paths, leaf->v_len, rule->target_uid, rule->uid_end, rule->deny_start, rule->deny_end);
    mutex_unlock(&nm_mutex);
    nm_dir_put(dir_node);
    if (ret)
        return ret;

    d_drop(dentry);
    return 0;

do_real_unlink:
    if (nm_inode_is_virtual(inode)) return -ENOENT;
    if (orig_iop && orig_iop->unlink)
        return orig_iop->unlink(dir, dentry);
    return -EPERM;
}

static inline const struct inode_operations *nm_get_real_iop(struct inode *dir)
{
    const struct inode_operations *iop;
    struct nm_dir_ops *ops;

    rcu_read_lock();
    iop = rcu_dereference(dir->i_op);
    ops = nm_get_nm_iop(iop);
    if (ops)
        iop = ops->orig_iop;
    rcu_read_unlock();
    return iop;
}

static int nm_hijacked_rename(IDMAP_ARG struct inode *old_dir, struct dentry *old_dentry,
                               struct inode *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    const struct inode_operations *orig_iop;
    struct inode *old_inode = d_inode(old_dentry);
    struct inode *new_inode = d_inode(new_dentry);

    if ((old_inode && nm_inode_is_virtual(old_inode)) || (new_inode && nm_inode_is_virtual(new_inode)))
        return -EPERM;

    orig_iop = nm_get_real_iop(old_dir);
    if (orig_iop && orig_iop->rename)
        return orig_iop->rename(IDMAP_CALL old_dir, old_dentry, new_dir, new_dentry, flags);
    return -EPERM;
}

static int nm_hijacked_rmdir(struct inode *dir, struct dentry *dentry)
{
    const struct inode_operations *orig_iop;
    struct inode *inode = d_inode(dentry);
    if (inode && nm_inode_is_virtual(inode))
        return -EPERM;
    orig_iop = nm_get_real_iop(dir);
    if (orig_iop && orig_iop->rmdir)
        return orig_iop->rmdir(dir, dentry);
    return -EPERM;
}

static int nm_hijacked_link(struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    const struct inode_operations *orig_iop;
    struct inode *inode = d_inode(old_dentry);

    if (inode && nm_inode_is_virtual(inode))
        return -EPERM;
    orig_iop = nm_get_real_iop(dir);
    if (orig_iop && orig_iop->link)
        return orig_iop->link(old_dentry, dir, new_dentry);
    return -EPERM;
}

static int nm_hijacked_drop_inode(struct inode *inode)
{
    struct nm_sop *nm_sop;
    if (nm_inode_is_virtual(inode)) return 1;

    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->drop_inode)
        return nm_sop->orig_sop->drop_inode(inode);

    return !inode->i_nlink || inode_unhashed(inode);
}

static void nm_hijacked_evict_inode(struct inode *inode)
{
    struct nm_sop *nm_sop;

    if (nm_inode_is_virtual(inode)) {
        nm_destroy_virtual_inode(inode);
        truncate_inode_pages_final(&inode->i_data);
        clear_inode(inode);
        return;
    }
    nm_destroy_hijacked_inode(inode);
    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->evict_inode) {
        nm_sop->orig_sop->evict_inode(inode);
    } else {
        truncate_inode_pages_final(&inode->i_data);
        clear_inode(inode);
    }
}

/*** file / inode / superblock operations ***/

static inline void nm_sync_inode_size(struct inode *v_inode, struct inode *r_inode)
{
    loff_t size = i_size_read(r_inode);
    if (unlikely(i_size_read(v_inode) != size))
        i_size_write(v_inode, size);
}

static int nm_open(struct inode *inode, struct file *file)
{
    struct nm_inode_info *info = inode->i_private;
    struct file *real_file;
    int open_flags;

    if (unlikely(!info)) return -ENODEV;
    if (unlikely(!info->r_path.dentry)) {
        file->private_data = NULL;
        return 0;
    }

    open_flags = file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC);
    if (S_ISDIR(inode->i_mode))
        real_file = dentry_open(&info->r_path, open_flags, file->f_cred);
    else
        real_file = backing_file_open(&file->f_path, open_flags, &info->r_path, file->f_cred);
    if (IS_ERR(real_file)) return PTR_ERR(real_file);

    if (!S_ISDIR(inode->i_mode)) nm_sync_inode_size(inode, file_inode(real_file));
    file->private_data = real_file;
    return 0;
}

static int nm_release(struct inode *inode, struct file *file)
{
    struct file *real_file = file->private_data;
    if (real_file)
        fput(real_file);
    file->private_data = NULL;
    return 0;
}

static loff_t nm_llseek(struct file *file, loff_t offset, int whence)
{
    struct file *real_file = file->private_data;
    loff_t pos;

    if (!real_file) return -EINVAL;

    switch (whence) {
    case SEEK_SET:
    case SEEK_CUR:
    case SEEK_END:
        return generic_file_llseek_size(file, offset, whence,
                                        MAX_LFS_FILESIZE,
                                        i_size_read(file_inode(real_file)));
    case SEEK_DATA:
    case SEEK_HOLE:
        pos = vfs_llseek(real_file, offset, whence);
        if (pos < 0) return pos;
        return vfs_setpos(file, pos, MAX_LFS_FILESIZE);
    default:
        return -EINVAL;
    }
}

static loff_t nm_dir_llseek(struct file *file, loff_t offset, int whence)
{
    struct file *real_file = file->private_data;
    loff_t pos;

    if (real_file && whence == SEEK_SET && !nm_is_virtual_pos(offset)) {
        pos = vfs_llseek(real_file, offset, SEEK_SET);
        if (pos < 0)
            return pos;
    }
    return default_llseek(file, offset, whence);
}

static void nm_file_end_write(struct file *file, loff_t pos, ssize_t written)
{
    struct file *real_file = file->private_data;

    if (written > 0 && real_file)
        nm_sync_inode_size(file_inode(file), file_inode(real_file));
}

static ssize_t nm_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
    struct file *file = iocb->ki_filp;
    struct file *real_file = file->private_data;
    struct backing_file_ctx ctx = {
        .cred = file->f_cred,
        .user_file = file,
    };

    if (!real_file) return -EINVAL;
    return backing_file_read_iter(real_file, to, iocb, iocb->ki_flags, &ctx);
}

static ssize_t nm_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
    struct file *file = iocb->ki_filp;
    struct file *real_file = file->private_data;
    struct backing_file_ctx ctx = {
        .cred = file->f_cred,
        .user_file = file,
        .end_write = nm_file_end_write,
    };

    if (!real_file) return -EINVAL;
    return backing_file_write_iter(real_file, from, iocb, iocb->ki_flags, &ctx);
}

static int nm_mmap(struct file *file, struct vm_area_struct *vma)
{
    struct file *real_file = file->private_data;
    struct backing_file_ctx ctx = {
        .cred = file->f_cred,
        .user_file = file,
    };

    if (!real_file) return -ENODEV;
    return backing_file_mmap(real_file, vma, &ctx);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static int nm_mmap_prepare(struct vm_area_desc *desc)
{
    return generic_file_mmap_prepare(desc);
}
#endif

static long nm_unlocked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct file *real_file = file->private_data;
    if (!real_file || !real_file->f_op->unlocked_ioctl) return -ENOTTY;
    return real_file->f_op->unlocked_ioctl(real_file, cmd, arg);
}

#ifdef CONFIG_COMPAT
static long nm_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct file *real_file = file->private_data;
    if (!real_file || !real_file->f_op->compat_ioctl) return -ENOTTY;
    return real_file->f_op->compat_ioctl(real_file, cmd, arg);
}
#endif

static ssize_t nm_splice_read(struct file *in, loff_t *ppos, struct pipe_inode_info *pipe,
                              size_t len, unsigned int flags)
{
    struct file *real_file = in->private_data;
    struct backing_file_ctx ctx = {
        .cred = in->f_cred,
        .user_file = in,
    };

    if (!real_file) return -EINVAL;
    return backing_file_splice_read(real_file, ppos, pipe, len, flags, &ctx);
}

static ssize_t nm_splice_write(struct pipe_inode_info *pipe, struct file *out,
                               loff_t *ppos, size_t len, unsigned int flags)
{
    struct file *real_file = out->private_data;
    struct backing_file_ctx ctx = {
        .cred = out->f_cred,
        .user_file = out,
        .end_write = nm_file_end_write,
    };

    if (!real_file) return -EINVAL;
    return backing_file_splice_write(pipe, real_file, ppos, len, flags, &ctx);
}

static int nm_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
    struct file *real_file = file->private_data;
    if (!real_file) return -EINVAL;
    return vfs_fsync_range(real_file, start, end, datasync);
}

static ssize_t nm_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
    struct inode *v_inode = d_backing_inode(dentry);
    struct nm_inode_info *info;
    struct inode *r_inode;

    if (unlikely(!v_inode)) return -ENOENT;
    info = v_inode->i_private;
    if (unlikely(!info)) return -EIO;
    if (!info->r_path.dentry) return 0;

    r_inode = d_backing_inode(info->r_path.dentry);
    if (unlikely(!r_inode)) return -ENOENT;
    if (!r_inode->i_op || !r_inode->i_op->listxattr) return 0;
    return r_inode->i_op->listxattr(info->r_path.dentry, buffer, size);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 11, 0)
static int nm_getattr(struct vfsmount *mnt, struct dentry *dentry, struct kstat *stat)
#else
static int nm_getattr(IDMAP_ARG const struct path *path, struct kstat *stat, u32 request_mask, unsigned int query_flags)
#endif
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
    struct dentry *dentry = path->dentry;
#endif
    struct inode *v_inode = d_backing_inode(dentry);
    struct nm_inode_info *info = v_inode->i_private;
    int res = 0;

    if (unlikely(!info)) return -EIO;
    if (unlikely(!info->r_path.dentry) || (v_inode->i_sb && nm_is_immutable_fs(v_inode->i_sb))) {
        if (info->r_path.dentry && !S_ISDIR(v_inode->i_mode)) {
            struct inode *r_inode = d_backing_inode(info->r_path.dentry);
            if (r_inode) nm_sync_inode_size(v_inode, r_inode);
        }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        generic_fillattr(IDMAP_CALL request_mask, v_inode, stat);
#else
        generic_fillattr(IDMAP_CALL v_inode, stat);
#endif
#ifdef NM_HAS_GETATTR_REQUEST_MASK
        if (v_inode->i_sb && nm_is_immutable_fs(v_inode->i_sb)) {
            stat->attributes |= STATX_ATTR_IMMUTABLE;
            stat->attributes_mask |= STATX_ATTR_IMMUTABLE | STATX_ATTR_COMPRESSED;
        }
#endif
    } else {
#if !defined(NM_HAS_GETATTR_REQUEST_MASK) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 11, 0)
        res = vfs_getattr_nosec(&info->r_path, stat);
#else
        res = vfs_getattr_nosec(&info->r_path, stat, request_mask, query_flags);
#endif
    }

    if (likely(res == 0)) {
        stat->ino = v_inode->i_ino;
        stat->dev = v_inode->i_sb->s_dev;
        stat->mode = nm_visible_mode(stat->mode);
    }
    
    return res;
}

static int nm_setattr(IDMAP_ARG struct dentry *dentry, struct iattr *attr)
{
    struct inode *v_inode = d_inode(dentry);
    struct nm_inode_info *info;
    struct inode *r_inode;
    struct iattr r_attr;
    bool need_write;
    int err;

    if (unlikely(!v_inode)) return -ENOENT;
    info = v_inode->i_private;
    if (unlikely(!info)) return -EIO;
    if (!info->r_path.dentry) return 0;

    r_inode = d_backing_inode(info->r_path.dentry);
    if (unlikely(!r_inode)) return -ENOENT;

    need_write = (info->r_path.mnt->mnt_sb != v_inode->i_sb);
    if (need_write) {
        err = nm_want_write_trylock(info->r_path.mnt);
        if (err)
            return err;
    } else if (__mnt_is_readonly(info->r_path.mnt)) {
        return -EROFS;
    }

    r_attr = *attr;
    r_attr.ia_valid &= ~(ATTR_FILE | ATTR_OPEN);
    r_attr.ia_file = NULL;

    inode_lock_nested(r_inode, I_MUTEX_CHILD);
    err = notify_change(IDMAP_PATH(info->r_path) info->r_path.dentry, &r_attr, NULL);
    inode_unlock(r_inode);

    if (need_write)
        mnt_drop_write(info->r_path.mnt);

    if (likely(!err)) {
        if (attr->ia_valid & ATTR_SIZE) i_size_write(v_inode, i_size_read(r_inode));
        if (attr->ia_valid & ATTR_MODE) v_inode->i_mode = nm_visible_mode(r_inode->i_mode);
        if (attr->ia_valid & ATTR_UID)  v_inode->i_uid = r_inode->i_uid;
        if (attr->ia_valid & ATTR_GID)  v_inode->i_gid = r_inode->i_gid;
        nm_sync_inode_times(v_inode, r_inode);
    }
    return err;
}

static const char *nm_get_link(struct dentry *dentry, struct inode *inode, struct delayed_call *done)
{
    struct nm_inode_info *info = inode->i_private;
    struct inode *real_inode;
    struct dentry *target_dentry;
    if (unlikely(!info || !info->r_path.dentry))
        return dentry ? ERR_PTR(-ENOENT) : ERR_PTR(-ECHILD);

    real_inode = d_backing_inode(info->r_path.dentry);
    target_dentry = dentry ? info->r_path.dentry : NULL;
    if (real_inode && real_inode->i_op->get_link) {
        return real_inode->i_op->get_link(target_dentry, real_inode, done);
    }

    return ERR_PTR(-EINVAL);
}

static int nm_dir_iterate_dir(struct file *file, struct dir_context *ctx)
{
    struct nm_inode_info *info = READ_ONCE(file_inode(file)->i_private);
    struct file *real_file = file->private_data;

    if (unlikely(!info)) return -ENODEV;
    return nm_iterate_view(file, ctx, real_file ? real_file->f_op : NULL, info->dir_node, false, info->opaque);
}

static struct dentry *nm_dir_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct nm_inode_info *info = dir->i_private;
    struct nm_rule_info rule_info = {0};
    struct inode *r_dir;
    struct dentry *backing;
    uid_t fsuid;
    bool uid_blocked, found = false;

    if (unlikely(!info))
        goto negative_dentry;

    uid_blocked = nm_is_uid_blocked((fsuid = current_fsuid().val));
    rcu_read_lock();
    struct nm_leaf *leaf = nm_find_leaf_in_dir(READ_ONCE(info->dir_node), dentry->d_name.name, dentry->d_name.len);
    if (leaf && !uid_blocked) found = nm_resolve_rule_from_leaf(leaf, fsuid, &rule_info);
    rcu_read_unlock();
    if (found) return nm_materialize_rule(dir, dentry, &rule_info, flags);

    if (info->opaque && !uid_blocked)
        goto negative_dentry;

    if (!info->r_path.dentry)
        goto negative_dentry;
    r_dir = d_backing_inode(info->r_path.dentry);
    if (unlikely(!r_dir))
        goto negative_dentry;

    backing = nm_lookup_one_len_unlocked(dentry->d_name.name, info->r_path.dentry, dentry->d_name.len);
    if (IS_ERR(backing))
        return backing;
    if (d_is_negative(backing)) {
        dput(backing);
        goto negative_dentry;
    }
    if (nm_inode_is_virtual(d_inode(backing))) {
        dput(backing);
        return ERR_PTR(-ELOOP);
    }
    rule_info = (struct nm_rule_info){
        .r_path = { .mnt = info->r_path.mnt },
        .v_ino = d_inode(backing)->i_ino,
        .key = (unsigned long)backing,
        .backing_child = true,
    };
    rule_info.r_path.dentry = backing;
    path_get(&rule_info.r_path);
    dput(backing);
    return nm_materialize_rule(dir, dentry, &rule_info, flags);

negative_dentry:
    nm_hijack_dentry_ops(dir, dentry, true);
    d_add(dentry, NULL);
    return NULL;
}

struct nm_xattr_proxy {
    struct xattr_handler fake;
    const struct xattr_handler *orig;
};

static int nm_xattr_get_ancestor_selinux(const struct xattr_handler *orig,
                                         struct dentry *dentry, const char *name,
                                         void *buffer, size_t size FLAGS_ARG,
                                         bool use_raw_get)
{
    struct dentry *cur;
    int depth;

    if (!dentry || !orig)
        return -ENODATA;

    cur = dget_parent(dentry);
    for (depth = 0; depth < 64 && cur; depth++) {
        struct inode *cinode = d_inode(cur);
        struct dentry *next;

        if (cinode && !nm_inode_is_virtual(cinode)) {
            int ret = -ENODATA;
#ifdef NM_HAS_XATTR__GET
            if (use_raw_get && orig->__get)
                ret = orig->__get(orig, cur, cinode, name, buffer, size);
            else if (orig->get)
                ret = orig->get(orig, cur, cinode, name, buffer, size FLAGS_VAL);
#else
            (void)use_raw_get;
            if (orig->get)
                ret = orig->get(orig, cur, cinode, name, buffer, size FLAGS_VAL);
#endif
            dput(cur);
            return ret;
        }
        if (IS_ROOT(cur))
            break;
        next = dget_parent(cur);
        dput(cur);
        cur = next;
    }
    if (cur)
        dput(cur);
    return -ENODATA;
}

static int nm_xattr_get(const struct xattr_handler *handler, struct dentry *dentry, struct inode *inode, const char *name, void *buffer, size_t size FLAGS_ARG)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        const char *full_name = xattr_full_name(handler, name);
        int ret = -ENODATA;

        if (likely(info && info->r_path.dentry)) {
            struct inode *r_inode = d_inode(info->r_path.dentry);
            if (likely(r_inode))
                ret = __vfs_getxattr(info->r_path.dentry, r_inode, full_name, buffer, size FLAGS_VAL);
        }
        if ((ret == -ENODATA || ret == -EOPNOTSUPP) &&
            !strcmp(full_name, XATTR_NAME_SELINUX))
            ret = nm_xattr_get_ancestor_selinux(proxy->orig, dentry, name, buffer, size FLAGS_VAL, false);
        return ret;
    }

    return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size FLAGS_VAL);
}

#ifdef NM_HAS_XATTR__GET
static int nm_xattr__get(const struct xattr_handler *handler, struct dentry *dentry,
                         struct inode *inode, const char *name, void *buffer, size_t size)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        const char *full_name = xattr_full_name(handler, name);
        int ret = -ENODATA;

        if (likely(info && info->r_path.dentry)) {
            struct inode *r_inode = d_inode(info->r_path.dentry);
            if (likely(r_inode))
                ret = __vfs_getxattr(info->r_path.dentry, r_inode, full_name, buffer, size);
        }
        if ((ret == -ENODATA || ret == -EOPNOTSUPP) &&
            !strcmp(full_name, XATTR_NAME_SELINUX))
            ret = nm_xattr_get_ancestor_selinux(proxy->orig, dentry, name, buffer, size, true);
        return ret;
    }

    if (proxy->orig->__get)
        return proxy->orig->__get(proxy->orig, dentry, inode, name, buffer, size);
    return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size);
}
#endif

static int nm_xattr_set(const struct xattr_handler *handler, IDMAP_ARG struct dentry *dentry,
                        struct inode *inode, const char *name, const void *buffer, size_t size, int flags)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        struct inode *r_inode;
        const char *full_name;
        bool need_write;
        int err;

        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        r_inode = d_backing_inode(info->r_path.dentry);
        if (unlikely(!r_inode)) return -ENODATA;
        if (sb_rdonly(r_inode->i_sb)) return -EROFS;

        need_write = (info->r_path.mnt->mnt_sb != inode->i_sb);
        if (need_write) {
            err = nm_want_write_trylock(info->r_path.mnt);
            if (err)
                return err;
        } else if (__mnt_is_readonly(info->r_path.mnt)) {
            return -EROFS;
        }

        full_name = xattr_full_name(handler, name);
        inode_lock_nested(r_inode, I_MUTEX_CHILD);
        if (buffer)
            err = __vfs_setxattr_locked(IDMAP_PATH(info->r_path) info->r_path.dentry, full_name, buffer, size, flags, NULL);
        else
            err = __vfs_removexattr_locked(IDMAP_PATH(info->r_path) info->r_path.dentry, full_name, NULL);
        inode_unlock(r_inode);

        if (need_write)
            mnt_drop_write(info->r_path.mnt);
        return err;
    }
    return proxy->orig->set(proxy->orig, IDMAP_CALL dentry, inode, name, buffer, size, flags);
}

static int nm_encode_fh(struct inode *inode, __u32 *fh, int *max_len, struct inode *parent)
{
    struct nm_sop *nm_sop;
    if (nm_inode_is_virtual(inode)) return -ESTALE;
    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (!nm_sop || !nm_sop->orig_export_op || !nm_sop->orig_export_op->encode_fh)
        return -EOPNOTSUPP;
    return nm_sop->orig_export_op->encode_fh(inode, fh, max_len, parent);
}

static bool nm_is_our_dops(struct nm_sop *nm_sop, const struct dentry_operations *dop)
{
    return dop == &nm_dops || (nm_sop && nm_find_sb_orig_dops(nm_sop, dop) != NULL);
}

static int nm_d_revalidate_common(struct inode *parent_inode, const struct qstr *name,
                                  struct dentry *dentry, unsigned int flags, bool weak)
{
    struct nm_dir_node *parent_dir = NULL;
    const struct dentry_operations *orig_dops = NULL;
    const struct dentry_operations *dop;
    struct inode *inode = READ_ONCE(dentry->d_inode);
    struct nm_dir_ops *iop = NULL;
    struct nm_sop *nm_sop = NULL;
    struct nm_rule *rule;
    bool has_rule = false, whiteout = false, match_rule = false, is_our_dops = false;
    uid_t fsuid;

    if (unlikely(!parent_inode)) return 1;
    if ((flags & LOOKUP_RENAME_TARGET) && inode && nm_inode_is_virtual(inode))
        return (flags & LOOKUP_RCU) ? -ECHILD : -EPERM;

    rcu_read_lock();
    const struct inode_operations *parent_iop = rcu_dereference(parent_inode->i_op);
    if (parent_iop == &nm_dir_iops) {
        struct nm_inode_info *pinfo = rcu_dereference(parent_inode->i_private);
        parent_dir = pinfo ? pinfo->dir_node : NULL;
    } else if ((iop = nm_get_nm_iop(parent_iop))) {
        parent_dir = rcu_dereference(iop->dir_node);
    }
    dop = READ_ONCE(dentry->d_op);
    nm_sop = nm_get_nm_sop(rcu_dereference(parent_inode->i_sb->s_op));
    is_our_dops = nm_is_our_dops(nm_sop, dop);

    struct nm_inode_info *bound = inode && nm_inode_is_virtual(inode) ? rcu_dereference(inode->i_private) : NULL;
    struct nm_leaf *leaf = !bound ? NULL : inode->i_op == &nm_file_iops ? bound->leaf :
                           bound->dir_node ? smp_load_acquire(&bound->dir_node->owner) : NULL;
    if (!leaf || leaf->parent_dir != parent_dir || !nm_child_matches(leaf, name->name, name->len) || !rcu_access_pointer(leaf->rules))
        leaf = nm_find_leaf_in_dir(parent_dir, name->name, name->len);
    if (leaf && !nm_is_uid_blocked((fsuid = current_fsuid().val)) && (rule = nm_select_rule(leaf, fsuid))) {
        has_rule = true;
        if (rule->flags & NM_FLAG_WHITEOUT)
            whiteout = true;
        else if (inode && nm_inode_is_virtual(inode)) {
            if (rule->flags & NM_FLAG_IS_DIR)
                match_rule = nm_inode_matches_binding(inode, &rule->r_path, leaf->this_dir, rule->flags & NM_FLAG_OPAQUE);
            else
                match_rule = nm_binding_matches_rule(inode, rule);
        }
    }

    if (!has_rule)
        orig_dops = nm_find_sb_orig_dops(nm_sop, dop);
    rcu_read_unlock();

    if (whiteout && !inode) return 1;
    if (match_rule) return 1;
    if (!has_rule && inode && nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = READ_ONCE(inode->i_private);
        if (info && info->backing_child) {
            struct nm_inode_info *pinfo;
            struct dentry *backing, *backing_parent;
            bool valid;

            if (flags & LOOKUP_RCU) return -ECHILD;
            if (READ_ONCE(parent_inode->i_op) != &nm_dir_iops)
                return nm_drop_dentry(dentry, flags, weak);
            pinfo = READ_ONCE(parent_inode->i_private);
            backing_parent = pinfo ? pinfo->r_path.dentry : NULL;
            if (!backing_parent)
                return nm_drop_dentry(dentry, flags, weak);

            backing = nm_lookup_one_len_unlocked(name->name, backing_parent, name->len);
            if (IS_ERR(backing)) return PTR_ERR(backing);
            valid = (backing == info->r_path.dentry && d_is_positive(backing) && nm_inode_matches_attrs(inode, d_inode(backing)));
            dput(backing);
            return valid ? 1 : nm_drop_dentry(dentry, flags, weak);
        }
    }

    if (has_rule || (inode && nm_inode_is_virtual(inode)) || (!inode && is_our_dops))
        return nm_drop_dentry(dentry, flags, weak);
    return nm_call_orig_revalidate(orig_dops, parent_inode, name, dentry, flags, weak);
}

static int nm_d_revalidate_snapshot(struct dentry *dentry, unsigned int flags, bool weak)
{
    if (flags & LOOKUP_RCU) {
        unsigned int seq = raw_seqcount_begin(&dentry->d_seq);
        struct dentry *parent = READ_ONCE(dentry->d_parent);
        struct inode *parent_inode = parent ? d_inode_rcu(parent) : NULL;
        struct qstr name = {
            .hash = READ_ONCE(dentry->d_name.hash),
            .len = READ_ONCE(dentry->d_name.len),
            .name = READ_ONCE(dentry->d_name.name),
        };
        int ret;

        if (read_seqcount_retry(&dentry->d_seq, seq) || !name.name)
            return -ECHILD;
        ret = nm_d_revalidate_common(parent_inode, &name, dentry, flags, weak);
        if (ret >= 0 && read_seqcount_retry(&dentry->d_seq, seq))
            return -ECHILD;
        return ret;
    } else {
        struct dentry *parent = dget_parent(dentry);
        struct name_snapshot snap;
        int ret;

        take_dentry_name_snapshot(&snap, dentry);
        ret = nm_d_revalidate_common(d_inode(parent), &snap.name, dentry, flags, weak);
        release_dentry_name_snapshot(&snap);
        dput(parent);
        return ret;
    }
}

static int nm_d_weak_revalidate(struct dentry *dentry, unsigned int flags)
{
    return nm_d_revalidate_snapshot(dentry, flags, true);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static int nm_d_revalidate(struct inode *parent_inode, const struct qstr *name, struct dentry *dentry, unsigned int flags) {
    return nm_d_revalidate_common(parent_inode, name, dentry, flags, false);
}
#else
static int nm_d_revalidate(struct dentry *dentry, unsigned int flags) {
    return nm_d_revalidate_snapshot(dentry, flags, false);
}
#endif

static const struct dentry_operations nm_dops = {
    .d_revalidate = nm_d_revalidate,
    .d_weak_revalidate = nm_d_weak_revalidate,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static const struct file_operations nm_file_fops_mmap_prepare = {
    .owner = THIS_MODULE,
    .llseek = nm_llseek,
    .open = nm_open,
    .release = nm_release,
    .read_iter = nm_read_iter,
    .write_iter = nm_write_iter,
    .mmap_prepare = nm_mmap_prepare,
    .unlocked_ioctl = nm_unlocked_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = nm_compat_ioctl,
#endif
    .splice_read = nm_splice_read,
    .splice_write = nm_splice_write,
    .fsync = nm_fsync,
};
#endif

static const struct file_operations nm_file_fops = {
    .owner = THIS_MODULE,
    .llseek = nm_llseek,
    .open = nm_open,
    .release = nm_release,
    .read_iter = nm_read_iter,
    .write_iter = nm_write_iter,
    .mmap = nm_mmap,
    .unlocked_ioctl = nm_unlocked_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = nm_compat_ioctl,
#endif
    .splice_read = nm_splice_read,
    .splice_write = nm_splice_write,
    .fsync = nm_fsync,
};

static const struct inode_operations nm_file_iops = {
    .getattr = nm_getattr,
    .setattr = nm_setattr,
    .listxattr = nm_listxattr,
    .get_link = nm_get_link,
};

static const struct file_operations nm_dir_fops = {
    .owner = THIS_MODULE,
    .open = nm_open,
    .release = nm_release,
    .llseek = nm_dir_llseek,
    .read = generic_read_dir,
    .iterate_shared = nm_dir_iterate_dir,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
    .iterate = nm_dir_iterate_dir,
#endif
};

static const struct inode_operations nm_dir_iops = {
    .lookup = nm_dir_lookup,
    .getattr = nm_getattr,
    .setattr = nm_setattr,
    .listxattr = nm_listxattr,
};

/* --- Hijacking Management --- */

static void nm_install_export_hook(struct nm_sop *nm_sop)
{
    struct super_block *sb = nm_sop->sb;
    if (!sb->s_export_op || !sb->s_export_op->encode_fh || nm_sop->orig_export_op) return;
    nm_sop->orig_export_op = sb->s_export_op;
    nm_sop->fake_export_op = *sb->s_export_op;
    nm_sop->fake_export_op.encode_fh = nm_encode_fh;
    smp_store_release(&sb->s_export_op, &nm_sop->fake_export_op);
    nm_debug("export_ops hijacked for dev: 0x%x\n", sb->s_dev);
}

static int nm_hijack_superblock(struct super_block *sb)
{
    struct nm_sop *nm_sop = nm_get_nm_sop(smp_load_acquire(&sb->s_op));
    lockdep_assert_held(&nm_mutex);

    if (nm_is_kernfs(sb))
        return -EOPNOTSUPP;

    if (!nm_sop) {
        if (!(nm_sop = kzalloc(sizeof(*nm_sop), GFP_KERNEL))) return -ENOMEM;
        nm_sop->orig_sop = sb->s_op;
        nm_sop->sb = sb;
        nm_sop->fake_sop = *sb->s_op;
        nm_sop->fake_sop.put_super = nm_hijacked_put_super;
        nm_sop->fake_sop.drop_inode = nm_hijacked_drop_inode;
        nm_sop->fake_sop.evict_inode = nm_hijacked_evict_inode;
        smp_store_release(&sb->s_op, &nm_sop->fake_sop);
        nm_install_export_hook(nm_sop);
        list_add_tail_rcu(&nm_sop->list, &nm_sb_list);
        nm_debug("Superblock successfully hijacked for dev: 0x%x\n", sb->s_dev);
    } else if (nm_sop->fake_xattr) {
        return 0;
    }

    if (sb->s_xattr && !nm_sop->fake_xattr) {
        const struct xattr_handler **new_array;
        struct nm_xattr_proxy *proxies;
        int count = 0;

        while (sb->s_xattr[count]) count++;
        if (!(new_array = kmalloc((count + 1) * sizeof(void *) + (count * sizeof(*proxies)), GFP_KERNEL))) return -ENOMEM;
        proxies = (void *)(new_array + count + 1);
        new_array[count] = NULL;
        for (int i = 0; i < count; i++) {
            proxies[i].orig = sb->s_xattr[i];
            proxies[i].fake = *sb->s_xattr[i];
            if (proxies[i].fake.get) proxies[i].fake.get = nm_xattr_get;
#ifdef NM_HAS_XATTR__GET
            if (proxies[i].fake.__get) proxies[i].fake.__get = nm_xattr__get;
#endif
            if (proxies[i].fake.set) proxies[i].fake.set = nm_xattr_set;
            new_array[i] = &proxies[i].fake;
        }
        nm_sop->orig_xattr = (const struct xattr_handler **)sb->s_xattr;
        nm_sop->fake_xattr = new_array;
        smp_store_release((const struct xattr_handler ***)&sb->s_xattr, new_array);
        nm_debug("xattr handlers successfully hijacked for dev: 0x%x\n", sb->s_dev);
    }

    return 0;
}

static inline int nm_hijack_dir_ops(struct nm_dir_node *dir_node, struct inode *inode)
{
    const struct inode_operations *iop = smp_load_acquire(&inode->i_op);
    struct nm_dir_ops *ops = nm_get_nm_iop(iop);
    int err;

    if (ops) return ops->dir_node == dir_node ? 0 : -EBUSY;
    const struct file_operations *fop = smp_load_acquire(&inode->i_fop);
    if ((ops = nm_get_nm_fop(fop))) return ops->dir_node == dir_node ? 0 : -EBUSY;
    bool iterate = fop && (fop->iterate_shared
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
        || fop->iterate
#endif
    );

    if (!iop && !iterate) return -EOPNOTSUPP;
    if (!(ops = kmalloc(sizeof(*ops), GFP_KERNEL))) return -ENOMEM;
    if ((err = nm_hijack_superblock(inode->i_sb))) {
        kfree(ops);
        return err;
    }

    ops->orig_iop = iop;
    ops->orig_fop = fop;
    ops->dir_node = dir_node;
    if (iop) {
        ops->fake_iop = *iop;
        ops->fake_iop.lookup = nm_hijacked_lookup;
        if (iop->unlink) ops->fake_iop.unlink = nm_hijacked_unlink;
        if (iop->rename) ops->fake_iop.rename = nm_hijacked_rename;
        if (iop->rmdir)  ops->fake_iop.rmdir  = nm_hijacked_rmdir;
        if (iop->link)   ops->fake_iop.link   = nm_hijacked_link;
    }
    if (fop) {
        ops->fake_fop = *fop;
        if (fop->iterate_shared) ops->fake_fop.iterate_shared = nm_hijacked_iterate_dir;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
        if (fop->iterate) ops->fake_fop.iterate = nm_hijacked_iterate_dir;
#endif
    }
    atomic_inc(&dir_node->refs);
    if (iop) smp_store_release(&inode->i_op, &ops->fake_iop);
    if (fop) smp_store_release(&inode->i_fop, &ops->fake_fop);

    nm_debug("Successfully hijacked VFS ops for parent dir (ino: %lu)\n", (unsigned long)inode->i_ino);
    return 0;
}

static __always_inline const struct dentry_operations *nm_get_or_init_sb_dops(
    struct nm_sop *nm_sop, const struct dentry_operations *orig)
{
    int i;

    if (!nm_sop || !orig)
        return NULL;

    for (i = 0; i < NM_MAX_SB_DOPS; i++) {
        struct nm_dops_slot *slot = &nm_sop->dops_slots[i];
        const struct dentry_operations *cur = smp_load_acquire(&slot->orig_dops);

        if (cur == orig)
            return &slot->fake_dops;
        if (cur == NULL) {
            if (cmpxchg(&slot->orig_dops, NULL, NM_DOP_INITIALIZING) == NULL) {
                slot->fake_dops = *orig;
                slot->fake_dops.d_revalidate = nm_d_revalidate;
                slot->fake_dops.d_weak_revalidate = nm_d_weak_revalidate;
                smp_store_release(&slot->orig_dops, orig);
                return &slot->fake_dops;
            }
            while ((cur = smp_load_acquire(&slot->orig_dops)) == NM_DOP_INITIALIZING)
                cpu_relax();
            if (cur == orig)
                return &slot->fake_dops;
        } else if (cur == NM_DOP_INITIALIZING) {
            while ((cur = smp_load_acquire(&slot->orig_dops)) == NM_DOP_INITIALIZING)
                cpu_relax();
            if (cur == orig)
                return &slot->fake_dops;
        }
    }
    return NULL;
}

static void nm_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected)
{
#define DCACHE_OPS (DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_DELETE | DCACHE_OP_PRUNE | DCACHE_OP_REAL)
    const struct dentry_operations *orig, *fake;
    struct nm_sop *nm_sop;
    typeof(dentry->d_flags) new_flags;

    if (unlikely(!dentry || !dir)) return;

    rcu_read_lock();
    nm_sop = nm_get_nm_sop(rcu_dereference(dir->i_sb->s_op));
    orig = READ_ONCE(dentry->d_op);
    if (nm_is_our_dops(nm_sop, orig)) {
        rcu_read_unlock();
        return;
    }

    spin_lock(&dentry->d_lock);
    if (unlikely(!d_unhashed(dentry))) {
        spin_unlock(&dentry->d_lock);
        rcu_read_unlock();
        return;
    }
    orig = dentry->d_op;
    if (nm_is_our_dops(nm_sop, orig)) {
        spin_unlock(&dentry->d_lock);
        rcu_read_unlock();
        return;
    }

    if (!orig) {
        new_flags = dentry->d_flags & ~DCACHE_OPS;
        new_flags |= (DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
        dentry->d_op = &nm_dops;
        smp_store_release(&dentry->d_flags, new_flags);
    } else if ((fake = nm_get_or_init_sb_dops(nm_sop, orig))) {
        new_flags = dentry->d_flags | DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE;
        dentry->d_op = fake;
        smp_store_release(&dentry->d_flags, new_flags);
    } else if (injected && !orig->d_release) {
        new_flags = dentry->d_flags & ~DCACHE_OPS;
        new_flags |= (DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
        dentry->d_op = &nm_dops;
        smp_store_release(&dentry->d_flags, new_flags);
    }

    spin_unlock(&dentry->d_lock);
    rcu_read_unlock();
}

static void nm_clear_dops_sb(struct nm_sop *nm_sop, bool restore_dops)
{
    struct super_block *sb = nm_sop->sb;
    struct inode *inode;
    struct dentry *dentry;
    spin_lock(&sb->s_inode_list_lock);
    list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
        bool is_virtual = nm_inode_is_virtual(inode);
        spin_lock(&inode->i_lock);
        for_each_alias(dentry, inode) {
            const struct dentry_operations *dop, *orig;
            spin_lock(&dentry->d_lock);
            dop = dentry->d_op;
            if (dop && nm_is_our_dops(nm_sop, dop)) {
                orig = (dop == &nm_dops) ? NULL : nm_find_sb_orig_dops(nm_sop, dop);
                if (!restore_dops) {
                    typeof(dentry->d_flags) new_flags = dentry->d_flags;
                    if (orig) {
                        if (!orig->d_revalidate)
                            new_flags &= ~DCACHE_OP_REVALIDATE;
                        if (!orig->d_weak_revalidate)
                            new_flags &= ~DCACHE_OP_WEAK_REVALIDATE;
                    } else {
                        new_flags &= ~(
                            DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE |
                            DCACHE_OP_DELETE | DCACHE_OP_PRUNE |
                            DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_REAL | DCACHE_DONTCACHE);
                    }
                    smp_store_release(&dentry->d_flags, new_flags);
                } else {
                    WRITE_ONCE(dentry->d_op, orig);
                }
            }
            spin_unlock(&dentry->d_lock);

            if (!restore_dops && is_virtual)
                d_drop(dentry);
        }
        spin_unlock(&inode->i_lock);
    }
    spin_unlock(&sb->s_inode_list_lock);
}

static void nm_sop_rcu_free(struct rcu_head *head)
{
    struct nm_sop *nm_sop = container_of(head, struct nm_sop, rcu);
    kfree(nm_sop->fake_xattr);
    kfree(nm_sop);
}

static void nm_unhook_superblock_locked(struct nm_sop *nm_sop)
{
    struct super_block *sb = nm_sop->sb;

    if (READ_ONCE(sb->s_op) == &nm_sop->fake_sop)
        smp_store_release(&sb->s_op, nm_sop->orig_sop);
    if (nm_sop->orig_export_op && READ_ONCE(sb->s_export_op) == &nm_sop->fake_export_op)
        smp_store_release(&sb->s_export_op, nm_sop->orig_export_op);
    if (nm_sop->fake_xattr && READ_ONCE(sb->s_xattr) == nm_sop->fake_xattr)
        smp_store_release((const struct xattr_handler ***)&sb->s_xattr, nm_sop->orig_xattr);
    list_del_rcu(&nm_sop->list);
    call_rcu(&nm_sop->rcu, nm_sop_rcu_free);
}

static void nm_hijacked_put_super(struct super_block *sb)
{
    const struct super_operations *orig_sop;
    struct nm_sop *nm_sop;

    mutex_lock(&nm_mutex);
    orig_sop = smp_load_acquire(&sb->s_op);
    if ((nm_sop = nm_get_nm_sop(orig_sop))) {
        orig_sop = nm_sop->orig_sop;
        if (nm_sop->sb == sb) nm_unhook_superblock_locked(nm_sop);
    }
    mutex_unlock(&nm_mutex);

    if (orig_sop && orig_sop->put_super)
        orig_sop->put_super(sb);
}

static void nm_restore_superblocks(void)
{
    struct nm_sop *nm_sop, *tmp;
    struct inode *inode;
    list_for_each_entry_safe(nm_sop, tmp, &nm_sb_list, list) {
        struct super_block *sb = nm_sop->sb;

        nm_clear_dops_sb(nm_sop, false);
        shrink_dcache_sb(sb);
        synchronize_rcu();
        nm_clear_dops_sb(nm_sop, true);
        synchronize_rcu();
        spin_lock(&sb->s_inode_list_lock);
        list_for_each_entry(inode, &sb->s_inodes, i_sb_list)
            nm_destroy_hijacked_inode(inode);
        spin_unlock(&sb->s_inode_list_lock);
        nm_unhook_superblock_locked(nm_sop);
        nm_debug("Successfully cured superblock for dev: 0x%x\n", sb->s_dev);
    }
}

/*** Module Management ***/

static struct nm_dir_node *nm_alloc_dir_node(void)
{
    struct nm_dir_node *dir_node = kzalloc(sizeof(*dir_node), GFP_KERNEL);
    if (dir_node) atomic_set(&dir_node->refs, 1);
    return dir_node;
}

static struct nm_child_array *nm_alloc_child_array(int count)
{
    u16 slots = nm_child_slots_for(count);
    size_t sz = ALIGN(sizeof(struct nm_child_array) + slots * sizeof(u32), 8) + count * sizeof(struct nm_child);
    struct nm_child_array *array = kmalloc(sz, GFP_KERNEL);
    if (array) {
        array->count = count;
        array->bucket_slots = slots;
        array->bloom[0] = 0;
        array->bloom[1] = 0;
    }
    return array;
}

static void nm_rebuild_children(struct nm_child_array *array, struct nm_child_array *old, struct nm_child extra, int skip)
{
    int count = old ? old->count : 0;
    struct nm_child *entries = nm_entries(array);
    u16 b;

    if (!array->bucket_slots) {
        int at = 0;
        for (int i = 0; i < count; i++)
            if (i != skip) entries[at++] = nm_entries(old)[i];
        if (extra.leaf) entries[at] = extra;
        return;
    }

    memset(array->starts, 0, array->bucket_slots * sizeof(u32));
    for (int i = 0; i < count; i++)
        if (i != skip) array->starts[nm_child_bucket(array, nm_entries(old)[i].hash)]++;
    if (extra.leaf) array->starts[nm_child_bucket(array, extra.hash)]++;

    for (b = 1; b < array->bucket_slots; b++)
        array->starts[b] += array->starts[b - 1];

    for (int i = count - 1; i >= 0; i--) {
        if (i == skip) continue;
        struct nm_child *child = &nm_entries(old)[i];
        entries[--array->starts[nm_child_bucket(array, child->hash)]] = *child;
    }
    if (extra.leaf)
        entries[--array->starts[nm_child_bucket(array, extra.hash)]] = extra;
}

static bool nm_rules_need_readdir(struct nm_leaf *leaf, struct nm_rule_array *rules)
{
    for (int i = 0; i < rules->count; i++)
        if (nm_rule_needs_readdir(leaf, &rules->rules[i])) return true;
    return false;
}

static void nm_publish_child_view_locked(struct nm_dir_node *dir_node, struct nm_child_array *children)
{
    struct nm_child_array *old = rcu_dereference_protected(dir_node->children, lockdep_is_held(&nm_mutex));
    rcu_assign_pointer(dir_node->children, children);
    if (!children) {
        WRITE_ONCE(dir_node->readdir_count, 0);
        if (dir_node->pinned_dentry) {
            struct dentry *pinned = dir_node->pinned_dentry;
            dir_node->pinned_dentry = NULL;
            dput(pinned);
        }
    }
    if (old) kfree_rcu(old, rcu);
}

static int nm_inject_child_locked(struct nm_dir_node *dir_node, struct nm_leaf *leaf, const char *name, size_t name_len)
{
    struct nm_child_array *array, *old = rcu_dereference_protected(dir_node->children, lockdep_is_held(&nm_mutex));
    int count = old ? old->count : 0;

    if (unlikely(!name_len || name_len > NAME_MAX)) return -EINVAL;
    if (nm_find_leaf_in_dir(dir_node, name, name_len)) return -EEXIST;
    leaf->child_len = name_len;
    struct nm_child child = { .leaf = leaf, .hash = nm_name_hash(name, name_len) };
    leaf->child_hash = (u16)child.hash;

    if (!(array = nm_alloc_child_array(count + 1))) return -ENOMEM;
    if (old && old->bucket_slots && array->bucket_slots == old->bucket_slots) {
        u32 bucket = nm_child_bucket(array, child.hash), pos = old->starts[bucket + 1];
        u16 i;
        for (i = 0; i <= bucket; i++) array->starts[i] = old->starts[i];
        for (; i < array->bucket_slots; i++) array->starts[i] = old->starts[i] + 1;
        memcpy(nm_entries(array), nm_entries(old), pos * sizeof(struct nm_child));
        nm_entries(array)[pos] = child;
        memcpy(nm_entries(array) + pos + 1, nm_entries(old) + pos, (count - pos) * sizeof(struct nm_child));
    } else nm_rebuild_children(array, old, child, -1);

    if (array->count <= 128) {
        struct nm_child *entries = nm_entries(array);
        for (int bi = 0; bi < array->count; bi++)
            nm_child_bloom_set(array, entries[bi].hash);
    }

    leaf->parent_dir = dir_node;
    atomic_inc(&dir_node->refs);
    if (nm_rules_need_readdir(leaf, rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(dir_node->readdir_count, dir_node->readdir_count + 1);
    nm_publish_child_view_locked(dir_node, array);
    return 0;
}

static struct nm_dir_node *nm_delete_child_locked(struct nm_leaf *leaf, bool clear)
{
    struct nm_dir_node *dir_node = leaf->parent_dir;
    struct nm_child_array *old, *array = NULL;

    if (!dir_node) return NULL;
    if (!(old = rcu_dereference_protected(dir_node->children, lockdep_is_held(&nm_mutex)))) return dir_node;
    if (!clear) {
        u32 bucket = 0;
        int pos = 0, end = old->count;
        if (old->bucket_slots) {
            bucket = nm_child_bucket(old, leaf->child_hash);
            pos = old->starts[bucket];
            end = old->starts[bucket + 1];
        }
        for (; pos < end && nm_entries(old)[pos].leaf != leaf; pos++) {}
        if (pos == end) return dir_node;
        if (old->count > 1) {
            int new_count = old->count - 1;
            if (!(array = nm_alloc_child_array(new_count))) return ERR_PTR(-ENOMEM);
            if (array->bucket_slots && array->bucket_slots == old->bucket_slots) {
                u16 i;
                for (i = 0; i <= bucket; i++) array->starts[i] = old->starts[i];
                for (; i < array->bucket_slots; i++) array->starts[i] = old->starts[i] - 1;
                memcpy(nm_entries(array), nm_entries(old), pos * sizeof(struct nm_child));
                memcpy(nm_entries(array) + pos, nm_entries(old) + pos + 1, (new_count - pos) * sizeof(struct nm_child));
            } else nm_rebuild_children(array, old, (struct nm_child){0}, pos);
            if (array->count <= 128) {
                struct nm_child *entries = nm_entries(array);
                for (int bi = 0; bi < array->count; bi++)
                    nm_child_bloom_set(array, entries[bi].hash);
            }
        }
    }
    nm_publish_child_view_locked(dir_node, array);
    if (array && nm_rules_need_readdir(leaf, rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(dir_node->readdir_count, dir_node->readdir_count - 1);
    return dir_node;
}

static struct nm_leaf *nm_find_leaf(const char *path, u16 len, u32 hash)
{
    struct nm_leaf *leaf;
    hash_for_each_possible(nm_leaves_ht, leaf, ht_node, hash) {
        if (leaf->v_hash == hash && leaf->v_len == len && !memcmp(leaf->paths, path, len)) return leaf;
    }
    return NULL;
}

static struct nm_rule_array *nm_alloc_rule_array(int count)
{
    struct nm_rule_array *arr = kmalloc(sizeof(struct nm_rule_array) + count * sizeof(struct nm_rule), GFP_KERNEL);
    if (arr) arr->count = count;
    return arr;
}

static int nm_unwrap_virtual_backing(struct path *path)
{
    struct inode *inode = d_backing_inode(path->dentry);
    struct nm_inode_info *info;
    struct path backing;

    if (!nm_inode_is_virtual(inode)) return 0;
    info = READ_ONCE(inode->i_private);
    if (!info || !info->r_path.dentry || !info->r_path.mnt) return -EINVAL;

    backing = info->r_path;
    path_get(&backing);
    path_put(path);
    *path = backing;
    return 0;
}

static int nm_prepare_rule(const char *r_path, u32 flags, unsigned int uid, unsigned int uid_end,
                           unsigned int deny_start, unsigned int deny_end, struct nm_rule *out)
{
    if (flags & ~(NM_FLAG_VIRTUAL_DIR | NM_FLAG_WHITEOUT | NM_FLAG_OPAQUE)) return -EINVAL;
    if ((flags & NM_FLAG_WHITEOUT) && (flags & (NM_FLAG_VIRTUAL_DIR | NM_FLAG_OPAQUE))) return -EINVAL;
    bool backed = !(flags & (NM_FLAG_WHITEOUT | NM_FLAG_VIRTUAL_DIR));
    if (backed && !r_path) return -EINVAL;
    if (flags & NM_FLAG_VIRTUAL_DIR) flags |= NM_FLAG_IS_DIR;

    memset(out, 0, sizeof(*out));
    out->flags = flags;
    out->target_uid = uid;
    out->uid_end = uid_end;
    out->deny_start = deny_start;
    out->deny_end = deny_end;
    if (backed) {
        int err = kern_path(r_path, LOOKUP_FOLLOW, &out->r_path);
        if (err) return err;
        err = nm_unwrap_virtual_backing(&out->r_path);
        if (err) {
            path_put(&out->r_path);
            return err;
        }
        struct inode *inode = d_backing_inode(out->r_path.dentry);
        if (!inode || nm_inode_is_virtual(inode) || (!S_ISDIR(inode->i_mode) && (flags & NM_FLAG_OPAQUE))) {
            path_put(&out->r_path);
            return -EINVAL;
        }
        if (S_ISDIR(inode->i_mode)) out->flags |= NM_FLAG_IS_DIR;
    }
    return 0;
}

static inline void nm_copy_rule(struct nm_rule *dst, const struct nm_rule *src)
{
    *dst = *src;
    if (dst->r_path.dentry) path_get(&dst->r_path);
}

static struct nm_leaf *nm_alloc_leaf(const char *path, u16 len, u32 hash)
{
    struct nm_leaf *leaf = kzalloc(sizeof(*leaf) + len + 1, GFP_KERNEL);
    if (!leaf) return ERR_PTR(-ENOMEM);

    atomic_set(&leaf->refs, 1);
    memcpy(leaf->paths, path, len);
    leaf->v_len = len;
    leaf->v_hash = hash;
    leaf->v_ino = hash;
    return leaf;
}

static void nm_resolve_anchor_locked(struct nm_leaf *leaf)
{
    struct path anchor;
    struct inode *inode;
    struct nm_dir_ops *ops;
    struct nm_dir_node *dir;

    if (kern_path(leaf->paths, LOOKUP_FOLLOW, &anchor)) return;
    inode = d_backing_inode(anchor.dentry);
    if (!S_ISDIR(inode->i_mode)) {
        path_put(&anchor);
        return;
    }

    leaf->v_ino = inode->i_ino;
    d_drop(anchor.dentry);
    leaf->anchor = anchor;

    if (inode->i_op != &nm_dir_iops) {
        ops = nm_get_nm_iop(smp_load_acquire(&inode->i_op));
        if (!ops) ops = nm_get_nm_fop(smp_load_acquire(&inode->i_fop));
        dir = ops ? ops->dir_node : NULL;
        if (dir && !READ_ONCE(dir->owner)) {
            leaf->this_dir = dir;
            atomic_inc(&dir->refs);
        }
    }
}

static void nm_free_leaf(struct nm_leaf *leaf, bool deferred)
{
    if (leaf->anchor.dentry) path_put(&leaf->anchor);
    nm_dir_put(leaf->this_dir);
    nm_dir_put(leaf->parent_dir);
    if (deferred) kfree_rcu(leaf, rcu);
    else kfree(leaf);
}

static void nm_leaf_put(struct nm_leaf *leaf)
{
    if (leaf && atomic_dec_and_test(&leaf->refs)) nm_free_leaf(leaf, true);
}

static void nm_rule_array_free(struct nm_rule_array *arr)
{
    for (int i = 0; i < arr->count; i++) {
        if (arr->rules[i].r_path.dentry) path_put(&arr->rules[i].r_path);
    }
    kfree(arr);
}

static void nm_reclaim(struct work_struct *work)
{
    for (;;) {
        struct nm_rule_array *arrays;
        struct nm_leaf *leaves;
        struct nm_dir_node *dirs;
        unsigned long flags;

        mutex_lock(&nm_mutex);
        arrays = nm_retired_arrays;
        leaves = nm_retired_leaves;
        nm_retired_arrays = NULL;
        nm_retired_leaves = NULL;
        mutex_unlock(&nm_mutex);

        spin_lock_irqsave(&nm_reclaim_lock, flags);
        dirs = nm_retired_dirs;
        nm_retired_dirs = NULL;
        spin_unlock_irqrestore(&nm_reclaim_lock, flags);

        if (!arrays && !leaves && !dirs)
            break;

        synchronize_rcu();
        while (arrays) {
            struct nm_rule_array *arr = arrays;
            arrays = arr->next;
            nm_rule_array_free(arr);
        }
        while (leaves) {
            struct nm_leaf *leaf = leaves;
            leaves = leaf->next;
            nm_leaf_put(leaf);
        }
        while (dirs) {
            struct nm_dir_node *dir = dirs;
            dirs = dir->next_reclaim;
            if (dir->pinned_dentry)
                dput(dir->pinned_dentry);
            kfree(rcu_dereference_raw(dir->children));
            kfree(dir);
        }
    }
}

static atomic_t nm_shutdown_released = ATOMIC_INIT(0);
static void nm_shutdown_release(void)
{
    if (atomic_xchg(&nm_shutdown_released, 1))
        return;
    nm_clear_state(NM_CLEAR_UIDS | NM_CLEAR_RULES);
    flush_work(&nm_reclaim_work);
}

static int nm_reboot_notify(struct notifier_block *nb, unsigned long action, void *data)
{
    nm_shutdown_release();
    return NOTIFY_DONE;
}

static struct notifier_block nm_reboot_nb = {
    .notifier_call = nm_reboot_notify,
    .priority = INT_MAX,
};

static struct nm_rule_array nm_virtual_parent_rules = {
    .count = 1,
    .rules = { { .flags = NM_FLAG_IS_DIR | NM_FLAG_VIRTUAL_DIR } },
};

static void nm_retire_array_locked(struct nm_rule_array *arr)
{
    arr->next = nm_retired_arrays;
    nm_retired_arrays = arr;
    schedule_work(&nm_reclaim_work);
}

static void nm_publish_rules_locked(struct nm_leaf *leaf, struct nm_rule_array *array, struct nm_rule_array *old)
{
    struct nm_dir_node *parent = leaf->parent_dir;
    bool before = nm_rules_need_readdir(leaf, old);
    bool after = nm_rules_need_readdir(leaf, array);

    if (parent && !before && after) WRITE_ONCE(parent->readdir_count, parent->readdir_count + 1);
    rcu_assign_pointer(leaf->rules, array);
    if (parent && before && !after) WRITE_ONCE(parent->readdir_count, parent->readdir_count - 1);
    if (old != &nm_virtual_parent_rules) nm_retire_array_locked(old);
}

static void nm_retire_leaf_locked(struct nm_leaf *leaf)
{
    struct nm_rule_array *array = rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex));
    if (leaf->this_dir) WRITE_ONCE(leaf->this_dir->owner, NULL);
    RCU_INIT_POINTER(leaf->rules, NULL);
    leaf->next = nm_retired_leaves;
    nm_retired_leaves = leaf;
    if (array != &nm_virtual_parent_rules) nm_retire_array_locked(array);
    else schedule_work(&nm_reclaim_work);
}

static void nm_prepare_native_file(struct nm_leaf *leaf, struct nm_dir_node *dir_node, const struct path *parent, const char *name)
{
    switch (parent->dentry->d_sb->s_magic) {
#if defined(EROFS_SUPER_MAGIC_V1) && BITS_PER_LONG == 64
    case EROFS_SUPER_MAGIC_V1:
#endif
    case SQUASHFS_MAGIC:
        break;
    default:
        return;
    }
    struct nm_rule_array *rules = rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex));
    struct nm_rule *rule = &rules->rules[0];
    struct inode *r_inode = rule->r_path.dentry ? d_backing_inode(rule->r_path.dentry) : NULL;
    struct path path;

    if (dir_node->owner || rule->flags || !r_inode || !S_ISREG(r_inode->i_mode)) return;
    if (vfs_path_lookup(parent->dentry, parent->mnt, name, 0, &path)) return;
    struct inode *inode = d_backing_inode(path.dentry);
    if (path.dentry->d_parent == parent->dentry && S_ISREG(inode->i_mode) && inode->i_nlink == 1) {
        leaf->v_ino = inode->i_ino;
        leaf->native_file = true;
    }
    path_put(&path);
}

static int nm_generate_virtual_topology(struct nm_leaf *target, unsigned int uid)
{
    struct nm_leaf *child = target, *parent;
    struct hlist_node *h_tmp;
    int len = target->v_len, err = 0;
    HLIST_HEAD(pending);

    while (len > 1) {
        int slash = len - 1;
        while (slash > 0 && target->paths[slash] != '/') slash--;
        int parent_len = slash ? slash : 1;
        const char *name = target->paths + slash + 1;
        int name_len = len - slash - 1;
        u32 hash = nm_name_hash(target->paths, parent_len);

        if ((parent = nm_find_leaf(target->paths, parent_len, hash))) {
            struct nm_rule *rule = nm_select_rule(parent, uid);
            if ((rule && !(rule->flags & NM_FLAG_IS_DIR)) || !parent->this_dir) { err = -ENOTDIR; break; }
            if (parent->anchor.dentry && (err = nm_hijack_dir_ops(parent->this_dir, d_backing_inode(parent->anchor.dentry)))) break;
            err = nm_inject_child_locked(parent->this_dir, child, name, name_len);
            if (!err && parent->anchor.dentry) {
                struct dentry *dentry = nm_hash_and_lookup(parent->anchor.dentry, &(struct qstr)QSTR_INIT(name, name_len));
                if (dentry) { d_drop(dentry); dput(dentry); }
            }
            break;
        }

        char saved = target->paths[parent_len];
        target->paths[parent_len] = '\0';
        struct path path;
        int found = kern_path(target->paths, LOOKUP_FOLLOW, &path);
        target->paths[parent_len] = saved;
        if (!found) {
            struct inode *inode = d_backing_inode(path.dentry);
            struct nm_dir_node *dir = NULL;
            bool virtual = inode->i_op == &nm_dir_iops;
            if (!S_ISDIR(inode->i_mode)) {
                err = -ENOTDIR;
            } else if (virtual) {
                dir = ((struct nm_inode_info *)inode->i_private)->dir_node;
                if (dir) atomic_inc(&dir->refs);
                else err = -EOPNOTSUPP;
            } else {
                struct nm_dir_ops *ops = nm_get_nm_iop(smp_load_acquire(&inode->i_op));
                if (!ops) ops = nm_get_nm_fop(smp_load_acquire(&inode->i_fop));
                dir = ops ? ops->dir_node : NULL;
                if (dir) atomic_inc(&dir->refs);
                else dir = nm_alloc_dir_node();
                if (!dir) err = -ENOMEM;
            }
            if (!err && !virtual) {
                nm_prepare_native_file(child, dir, &path, name);
                err = nm_hijack_dir_ops(dir, inode);
            }
            if (!err && !(err = nm_inject_child_locked(dir, child, name, name_len))) {
                if (!virtual && !dir->owner && !dir->pinned_dentry) dir->pinned_dentry = dget(path.dentry);
                struct dentry *child = nm_hash_and_lookup(path.dentry, &(struct qstr)QSTR_INIT(name, name_len));
                if (child) { d_drop(child); dput(child); }
            }
            nm_dir_put(dir);
            path_put(&path);
            break;
        }

        parent = nm_alloc_leaf(target->paths, parent_len, hash);
        if (IS_ERR(parent)) { err = PTR_ERR(parent); break; }

        if (!(parent->this_dir = nm_alloc_dir_node())) {
            nm_free_leaf(parent, false);
            err = -ENOMEM;
            break;
        }
        parent->this_dir->owner = parent;
        RCU_INIT_POINTER(parent->rules, &nm_virtual_parent_rules);

        hlist_add_head(&parent->ht_node, &pending);
        err = nm_inject_child_locked(parent->this_dir, child, name, name_len);
        if (err) break;
        child = parent;
        len = parent_len;
    }

    hlist_for_each_entry_safe(parent, h_tmp, &pending, ht_node) {
        hlist_del(&parent->ht_node);
        if (!err) hash_add(nm_leaves_ht, &parent->ht_node, parent->v_hash);
        else {
            nm_delete_child_locked(parent, false);
            nm_retire_leaf_locked(parent);
        }
    }
    return err;
}

static struct nm_dir_node *nm_detach_leaf_locked(struct nm_leaf *leaf)
{
    struct nm_dir_node *parent = nm_delete_child_locked(leaf, false);
    if (IS_ERR(parent)) return parent;
    hash_del(&leaf->ht_node);
    nm_retire_leaf_locked(leaf);
    return parent;
}

static int nm_prune_empty_virtual_dirs_locked(struct nm_dir_node *dir)
{
    struct nm_leaf *leaf;
    while (dir && !rcu_access_pointer(dir->children) && (leaf = dir->owner)) {
        struct nm_rule_array *rules = rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex));
        int i;

        if (!rules) break;
        for (i = 0; i < rules->count; i++)
            if (!(rules->rules[i].flags & NM_FLAG_VIRTUAL_DIR)) break;
        if (i < rules->count) break;
        dir = nm_detach_leaf_locked(leaf);
        if (IS_ERR(dir)) return PTR_ERR(dir);
    }
    return 0;
}

/*** Rule Operations ***/

static int nm_add_rule_locked(const char *v_path, const char *r_path, u16 v_len, u16 r_len, u32 flags,
                              unsigned int uid, unsigned int uid_end, unsigned int deny_start, unsigned int deny_end)
{
    struct nm_rule new_rule;
    struct nm_leaf *leaf;
    struct nm_rule_array *old, *array;
    struct nm_dir_node *new_dir = NULL;
    int pos = 0, count, new_count, err = 0, j = 0;
    bool fresh, replace = false;

    if (atomic_read(&nm_shutdown_released))
        return -ESHUTDOWN;

    while (v_len > 1 && v_path[v_len - 1] == '/') v_len--;
    if (v_len <= 1 || v_path[0] != '/' || uid > uid_end) return -EINVAL;
    if (uid == 0 && uid_end == UINT_MAX) uid_end = 0;
    for (u16 i = 1; i < v_len; i++) {
        u16 start = i;
        while (i < v_len && v_path[i] != '/') {
            if (!v_path[i]) return -EINVAL;
            i++;
        }
        u16 len = i - start;
        if (!len || (len <= 2 && v_path[start] == '.' && (len == 1 || v_path[start + 1] == '.'))) return -EINVAL;
    }

    if (deny_start || deny_end) {
        if (!deny_start || !deny_end) return -EINVAL;
        if (deny_start > deny_end) { unsigned int t = deny_start; deny_start = deny_end; deny_end = t; }
        if (deny_start < uid || deny_end > uid_end) return -EINVAL;
    }

    char *r_buf = NULL;
    if (r_path && r_len && !(r_buf = kmemdup_nul(r_path, r_len, GFP_KERNEL))) return -ENOMEM;

    err = nm_prepare_rule(r_buf, flags, uid, uid_end, deny_start, deny_end, &new_rule);
    kfree(r_buf);
    if (err) return err;

    u32 hash = nm_name_hash(v_path, v_len);
    fresh = !(leaf = nm_find_leaf(v_path, v_len, hash));
    if (fresh && IS_ERR((leaf = nm_alloc_leaf(v_path, v_len, hash)))) {
        err = PTR_ERR(leaf);
        goto out_rule;
    }

    if ((new_rule.flags & NM_FLAG_IS_DIR) && !leaf->anchor.dentry)
        nm_resolve_anchor_locked(leaf);

    count = (old = rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex))) ? old->count : 0;

    if (uid == 0 && uid_end == 0) {
        replace = count && old->uid_count != count;
    } else {
        while (pos < count && (old->rules[pos].target_uid < uid || (old->rules[pos].target_uid == uid && old->rules[pos].uid_end < uid_end))) pos++;
        replace = pos < count && old->rules[pos].target_uid == uid && old->rules[pos].uid_end == uid_end;
        if (old) {
            for (int i = count - old->uid_count; i < count; i++) {
                if (replace && i == pos)
                    continue;
                if (nm_rules_overlap(&old->rules[i], &new_rule)) { err = -EEXIST; goto out_leaf; }
            }
        }
    }

    new_count = count + !replace;

    if ((new_rule.flags & NM_FLAG_IS_DIR) && !leaf->this_dir && !(new_dir = nm_alloc_dir_node())) {
        err = -ENOMEM;
        goto out_leaf;
    }

    if (!(array = nm_alloc_rule_array(new_count))) {
        err = -ENOMEM;
        goto out_dir;
    }

    for (int i = 0; i < pos; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->rules[j++] = new_rule;
    for (int i = pos + replace; i < count; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

    if (new_dir)
        leaf->this_dir = new_dir;
    if (fresh) {
        RCU_INIT_POINTER(leaf->rules, array);
        if (leaf->this_dir && !READ_ONCE(leaf->this_dir->owner))
            smp_store_release(&leaf->this_dir->owner, leaf);
        if ((err = nm_generate_virtual_topology(leaf, uid))) {
            nm_delete_child_locked(leaf, false);
            nm_retire_leaf_locked(leaf);
            return err;
        }
        hash_add(nm_leaves_ht, &leaf->ht_node, leaf->v_hash);
    } else {
        if (new_dir)
            smp_store_release(&new_dir->owner, leaf);
        nm_publish_rules_locked(leaf, array, old);
    }

    return 0;

out_dir:  nm_dir_put(new_dir);
out_leaf: if (fresh) nm_free_leaf(leaf, false);
out_rule: if (new_rule.r_path.dentry) path_put(&new_rule.r_path);
          return err;
}

static int nm_del_rule_locked(const char *path, u16 len, unsigned int uid,
                              unsigned int uid_end, unsigned int deny_start, unsigned int deny_end)
{
    struct nm_leaf *leaf;
    struct nm_rule_array *old, *array;
    int pos = 0, new_count;
    bool stub_virtual = false;

    while (len > 1 && path[len - 1] == '/') len--;
    if (uid == 0 && uid_end == UINT_MAX) uid_end = 0;
    if (!(leaf = nm_find_leaf(path, len, nm_name_hash(path, len))) || !(old = rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex)))) return 0;
    while (pos < old->count &&
           (old->rules[pos].target_uid != uid || old->rules[pos].uid_end != uid_end ||
            old->rules[pos].deny_start != deny_start || old->rules[pos].deny_end != deny_end)) pos++;
    if (pos == old->count) return 0;

    if (leaf->this_dir && rcu_access_pointer(leaf->this_dir->children) && ((old->rules[pos].flags & NM_FLAG_IS_DIR) || !pos || old->uid_count == old->count)) {
        if (old->rules[pos].flags & NM_FLAG_VIRTUAL_DIR) return 0;
        if (!old->uid_count) {
            nm_publish_rules_locked(leaf, &nm_virtual_parent_rules, old);
            return 0;
        }
        stub_virtual = true;
    }

    if (!stub_virtual && old->count == 1) {
        struct nm_dir_node *parent = nm_detach_leaf_locked(leaf);
        if (IS_ERR(parent)) return PTR_ERR(parent);
        return nm_prune_empty_virtual_dirs_locked(parent);
    }

    new_count = stub_virtual ? old->count : old->count - 1;

    if (!(array = nm_alloc_rule_array(new_count))) return -ENOMEM;

    for (int i = 0; i < pos; i++) nm_copy_rule(&array->rules[i], &old->rules[i]);
    if (stub_virtual)
        array->rules[pos] = (struct nm_rule){
            .target_uid = uid, .uid_end = uid_end,
            .deny_start = deny_start, .deny_end = deny_end,
            .flags = NM_FLAG_IS_DIR | NM_FLAG_VIRTUAL_DIR,
        };
    for (int i = pos + 1, j = pos + stub_virtual; i < old->count; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

    nm_publish_rules_locked(leaf, array, old);
    return 0;
}

static void nm_clear_state(int clear_flags)
{
    mutex_lock(&nm_mutex);
    if (clear_flags & NM_CLEAR_UIDS) {
        struct nm_uid_array *old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex));
        RCU_INIT_POINTER(nm_uids, NULL);
        nm_uid_check_disarm();
        if (old) kfree_rcu(old, rcu);
    }
    if (clear_flags & NM_CLEAR_RULES) {
        struct nm_leaf *leaf;
        struct hlist_node *tmp;
        int bkt;
        hash_for_each_safe(nm_leaves_ht, bkt, tmp, leaf, ht_node) {
            nm_delete_child_locked(leaf, true);
            hash_del(&leaf->ht_node);
            nm_retire_leaf_locked(leaf);
        }
    }
    if (clear_flags & NM_CLEAR_EXIT) nm_restore_superblocks();
    mutex_unlock(&nm_mutex);
}

/*** Payload Communication API ***/

#define NM_LIST_SKIP_BITS 20
#define NM_LIST_IDX_MASK ((1U << NM_LIST_SKIP_BITS) - 1U)

static int nm_process_payload(unsigned long user_addr, u32 total_size)
{
    struct nm_payload *payload;
    char *buf_ptr, *buf_end;
    size_t avail;
    int ret = 0;

    BUILD_BUG_ON(NM_LEAF_HT_BITS + NM_LIST_SKIP_BITS > 32);

    if (!total_size)
        total_size = sizeof(*payload);
    if (total_size < sizeof(*payload) || total_size > NM_MAX_PAYLOAD)
        return -EINVAL;

    payload = kvmalloc(total_size, GFP_KERNEL);
    if (!payload)
        return -ENOMEM;

    if (copy_from_user(payload, (const void __user *)user_addr, total_size)) {
        ret = -EFAULT;
        goto out_free;
    }

    if (payload->magic != NM_MAGIC_SIG) {
        ret = -EFAULT;
        goto out_free;
    }

    avail = total_size - offsetof(struct nm_payload, buffer);
    payload->status = 0;

    switch (payload->cmd) {
        case NM_CMD_GET_VERSION:
            memcpy(payload->buffer, NOMOUNT_VERSION, (payload->data_size = strlen(NOMOUNT_VERSION)));
            break;

        case NM_CMD_ADD_RULE: {
            unsigned int data_size = payload->data_size, offset = payload->arg1;
            if (data_size > avail || offset > data_size) { payload->status = -EINVAL; break; }
            buf_ptr = payload->buffer + offset;
            buf_end = payload->buffer + data_size;
            mutex_lock(&nm_mutex);
            while (buf_ptr < buf_end) {
                struct nm_rule_hdr h;
                int err;
                if ((size_t)(buf_end - buf_ptr) < sizeof(h)) {
                    if (!payload->status) payload->status = -EINVAL;
                    break;
                }
                memcpy(&h, buf_ptr, sizeof(h));
                if (unlikely(!h.v_len || h.v_len >= PATH_MAX || h.r_len >= PATH_MAX) ||
                        h.v_len + h.r_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) {
                    if (!payload->status) payload->status = -EINVAL;
                    break;
                }
                buf_ptr += sizeof(h);
                err = nm_add_rule_locked(buf_ptr, buf_ptr + h.v_len, h.v_len, h.r_len, h.flags, h.uid, h.uid_end, h.deny_start, h.deny_end);
                if (err && (!payload->status || (payload->status == -EEXIST && err != -EEXIST))) payload->status = err;
                buf_ptr += (size_t)(h.v_len + h.r_len);
            }
            mutex_unlock(&nm_mutex);
            payload->arg1 = buf_ptr - payload->buffer;
            break;
        }

        case NM_CMD_DEL_RULE: {
            unsigned int data_size = payload->data_size, offset = payload->arg1;
            if (data_size > avail || offset > data_size) { payload->status = -EINVAL; break; }
            buf_ptr = payload->buffer + offset;
            buf_end = payload->buffer + data_size;
            mutex_lock(&nm_mutex);
            while (buf_ptr < buf_end) {
                struct nm_del_hdr h;
                int err;
                if ((size_t)(buf_end - buf_ptr) < sizeof(h)) { payload->status = -EINVAL; break; }
                memcpy(&h, buf_ptr, sizeof(h));
                if (!h.v_len || h.v_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) { payload->status = -EINVAL; break; }
                buf_ptr += sizeof(h);
                err = nm_del_rule_locked(buf_ptr, h.v_len, h.uid, h.uid_end, h.deny_start, h.deny_end);
                if (!payload->status) payload->status = err;
                buf_ptr += h.v_len;
            }
            mutex_unlock(&nm_mutex);
            payload->arg1 = buf_ptr - payload->buffer;
            break;
        }

        case NM_CMD_ADD_UID:
            mutex_lock(&nm_mutex);
            payload->status = nm_uid_add(payload->target_uid);
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_DEL_UID:
            mutex_lock(&nm_mutex);
            payload->status = nm_uid_del(payload->target_uid);
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_BLOCK_ISOLATED_UIDS:
            mutex_lock(&nm_mutex);
            WRITE_ONCE(nm_block_isolated_uids, payload->arg1 != 0);
            if (payload->arg1) nm_uid_check_arm();
            else nm_uid_check_disarm();
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_GET_ISOLATED_STATE:
            payload->buffer[0] = READ_ONCE(nm_block_isolated_uids) ? '1' : '0';
            payload->buffer[1] = '\n';
            payload->data_size = 2;
            break;

        case NM_CMD_CLEAR_ALL:
        case NM_CMD_CLEAR_UIDS:
        case NM_CMD_CLEAR_RULES:
            nm_clear_state((payload->cmd == NM_CMD_CLEAR_ALL) ? (NM_CLEAR_UIDS | NM_CLEAR_RULES) :
                           (payload->cmd == NM_CMD_CLEAR_UIDS) ? NM_CLEAR_UIDS : NM_CLEAR_RULES);
            break;

        case NM_CMD_GET_LIST: {
            u32 start_bkt = payload->arg1 >> NM_LIST_SKIP_BITS, skip = payload->arg1 & NM_LIST_IDX_MASK;
            u32 bkt, bkt_idx = 0, next_arg = ~0U;
            if (start_bkt >= HASH_SIZE(nm_leaves_ht)) { payload->data_size = 0; payload->arg1 = ~0U; break; }
            buf_ptr = payload->buffer;
            buf_end = payload->buffer + avail;

            mutex_lock(&nm_mutex);
            for (bkt = start_bkt; bkt < HASH_SIZE(nm_leaves_ht); bkt++) {
                struct nm_leaf *leaf;
                bkt_idx = 0;
                hlist_for_each_entry(leaf, &nm_leaves_ht[bkt], ht_node) {
                    struct nm_rule_array *rules = rcu_dereference_protected(leaf->rules, lockdep_is_held(&nm_mutex));
                    if (!rules) continue;
                    for (int i = 0; i < rules->count; i++, bkt_idx++) {
                        struct nm_rule *r = &rules->rules[i];
                        struct nm_rule_hdr hdr;
                        char *p = NULL;
                        int r_len_str = 0;
                        if (bkt == start_bkt && bkt_idx < skip) continue;

                        size_t head_len = sizeof(struct nm_rule_hdr) + leaf->v_len;
                        if (head_len > (size_t)(buf_end - buf_ptr)) goto list_full;
                        if (r->r_path.dentry) {
                            p = d_path(&r->r_path, buf_ptr + head_len, buf_end - (buf_ptr + head_len));
                            if (IS_ERR(p)) {
                                if (PTR_ERR(p) == -ENAMETOOLONG) goto list_full;
                                payload->status = PTR_ERR(p);
                                goto list_done;
                            }
                            r_len_str = strnlen(p, buf_end - p);
                        }

                        if (head_len + r_len_str > (size_t)(buf_end - buf_ptr)) goto list_full;
                        if (p && p != buf_ptr + head_len) memmove(buf_ptr + head_len, p, r_len_str);
                        hdr = (struct nm_rule_hdr){
                            .flags = r->flags, .v_len = leaf->v_len, .r_len = r_len_str,
                            .uid = r->target_uid, .uid_end = r->uid_end,
                            .deny_start = r->deny_start, .deny_end = r->deny_end
                        };
                        memcpy(buf_ptr, &hdr, sizeof(hdr));
                        buf_ptr += sizeof(struct nm_rule_hdr);
                        memcpy(buf_ptr, leaf->paths, leaf->v_len); buf_ptr += leaf->v_len + r_len_str;
                    }
                }
            }
            goto list_done;
        list_full:
            if (buf_ptr == payload->buffer) payload->status = -ENAMETOOLONG;
            next_arg = (bkt << NM_LIST_SKIP_BITS) | (bkt_idx & NM_LIST_IDX_MASK);
        list_done:
            mutex_unlock(&nm_mutex);
            payload->data_size = buf_ptr - payload->buffer;
            payload->arg1 = next_arg;
            break;
        }

        case NM_CMD_GET_UIDS: {
            u32 *out = (u32 *)payload->buffer;
            u32 start_idx = payload->arg1;
            struct nm_uid_array *arr;
            int count = 0;

            rcu_guard();
            if ((arr = rcu_dereference(nm_uids))) {
                while (start_idx < arr->count && count < (avail / sizeof(*out))) {
                    out[count++] = arr->uids[start_idx++];
                }
            }
            payload->data_size = count * sizeof(*out);
            payload->arg1 = arr && start_idx < arr->count ? start_idx : ~0U;
            break;
        }

        default:
            payload->status = -EOPNOTSUPP;
            break;
    }

    if (copy_to_user((void __user *)user_addr, payload, total_size))
        ret = -EFAULT;

out_free:
    kvfree(payload);
    return ret;
}

static int nm_key_preparse(struct key_preparsed_payload *prep)
{
    unsigned long user_addr = 0;
    u32 total_size = 0;
    int ret;

    if (!ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN)) return -ENODEV;
    if (prep->datalen == sizeof(struct nm_key_payload)) {
        struct nm_key_payload kp;
        memcpy(&kp, prep->data, sizeof(kp));
        if (unlikely(kp.flags || kp.total_size < sizeof(struct nm_payload) || kp.total_size > NM_MAX_PAYLOAD))
            return -EINVAL;
        user_addr = kp.user_addr;
        total_size = kp.total_size;
    } else if (prep->datalen == 8) {
        memcpy(&user_addr, prep->data, 8);
    } else if (prep->datalen == 4) {
        u32 addr32;
        memcpy(&addr32, prep->data, 4);
        user_addr = addr32;
    } else return -EINVAL;
    if (user_addr) {
        ret = nm_process_payload(user_addr, total_size);
        if (ret)
            return ret;
    }
    return -ECANCELED;
}

static int dummy_key_instantiate(struct key *key, struct key_preparsed_payload *prep) { return -EINVAL; }
static void dummy_key_free_preparse(struct key_preparsed_payload *prep) { }

static struct key_type nm_key_type = {
    .name = "nomount",
    .preparse = nm_key_preparse,
    .free_preparse = dummy_key_free_preparse,
    .instantiate = dummy_key_instantiate,
};

static int __init nomount_init(void)
{
    int ret = register_key_type(&nm_key_type);
    if (ret) {
        nm_err("Failed to register key type (err: %d)\n", ret);
        return ret;
    }
    ret = register_reboot_notifier(&nm_reboot_nb);
    if (ret) {
        unregister_key_type(&nm_key_type);
        nm_err("Failed to register reboot notifier (err: %d)\n", ret);
        return ret;
    }
    get_random_bytes(&nm_name_salt, sizeof(nm_name_salt));
    nm_info("Loaded successfully\n");
    return 0;
}

static void __exit nomount_exit(void)
{
    unregister_reboot_notifier(&nm_reboot_nb);
    unregister_key_type(&nm_key_type);
    nm_clear_state(NM_CLEAR_UIDS | NM_CLEAR_RULES | NM_CLEAR_EXIT);
    flush_work(&nm_reclaim_work);
    rcu_barrier();
    nm_info("Unloaded successfully\n");
}

MODULE_LICENSE("GPL");
#ifdef MODULE
MODULE_VERSION(NOMOUNT_VERSION);
#endif
MODULE_AUTHOR("maxsteeel");
MODULE_DESCRIPTION("NoMount Path Redirection VFS Subsystem");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_EXPORT_ONLY");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_EXPORT_ONLY);
#endif

fs_initcall(nomount_init);
module_exit(nomount_exit);
