// SPDX-License-Identifier: GPL-2.0
/*
 * PQ-VeriFS eBPF LSM Kernel Enforcement Prototype (Linux 7.0+/7.2+ Target)
 *
 * Kernel compatibility & design notes:
 *   - Uses xattr name "security.bpf.pqvf" (suffix "bpf.pqvf" = 8 B) to satisfy
 *     Linux fs/bpf_fs_kfuncs.c prefix rules ("user." or "security.bpf.") AND fit
 *     inside a 256 B ext4 inode's 96 B inline xattr area (32 B hdr+entry + 64 B val = 96 B).
 *   - ERVC kernel map: implements a bounded 4-way set-associative eBWS frequency-pinned
 *     cache on BPF_MAP_TYPE_ARRAY (constant 4-iteration unrolled loops pass the eBPF
 *     verifier while enabling custom eBWS frequency pinning & admission control, which
 *     BPF_MAP_TYPE_LRU_HASH cannot customize; BPF_MAP_TYPE_LRU_HASH serves only as the
 *     zero-code pure-LRU kernel baseline).
 *   - Read-only fs-verity files: bpf_get_fsverity_digest() + bpf_verify_pkcs7_signature()
 *     (ASN.1 CMS/PKCS#7-wrapped ML-DSA on Linux 7.0+/7.2+) enables pure in-kernel verification.
 *   - Mutable files: synchronous blocking admission uses fanotify(FAN_OPEN_PERM), hashing
 *     the target directly via kernel-provided event->fd (which inherits FMODE_NONOTIFY) and
 *     excluding the pack store directory via FAN_MARK_IGNORED_MASK (or a separate unmonitored
 *     mount / dedicated worker thread) to eliminate self-deadlock; the BPF ring buffer below
 *     provides asynchronous audit and telemetry events.
 */

#ifdef __BPF__

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define PQVF_TAG_MAGIC          0x46565150u
#define PQVF_TAG_SIZE           64
#define PQVF_ERVC_WAYS          4
#define PQVF_ERVC_SETS          32768   /* 32,768 sets x 4 ways = 131,072 entries (~4 MB) */
#define PQVF_MAX_PACKS          8192
#define FMODE_WRITE             0x2

/* Unified 32-byte ERVC slot (matches user-space pqvf_vcache_entry_t ABI) */
struct pqvf_ervc_slot {
    __u64 ino;
    __u32 dev;
    __u32 pack_id;
    __u64 ver_tag;      /* i_version ^ (i_generation * mix) */
    __u32 freq_score;   /* eBWS working-set access counter */
    __u16 epoch;
    __u8  flags;        /* bit0=valid, bit1=static_pinned */
    __u8  algo_id;
};

struct pqvf_ervc_bucket {
    struct pqvf_ervc_slot ways[PQVF_ERVC_WAYS];
};

struct pqvf_pack_state {
    __u8  merkle_root[32];
    __u32 num_entries;
    __u32 verified;
    __u64 verified_ns;
};

struct pqvf_inline_tag_bpf {
    __u32 magic;
    __u8  version;
    __u8  algo_id;
    __u8  tier;
    __u8  flags;
    __u32 pack_id;
    __u32 entry_idx;
    __u64 evm_meta_prefix; /* Fast L1 pre-filter; full 128b + raw fields verified in 96B leaf */
    __u32 file_size_lo;
    __u32 tag_crc32;
    __u8  digest[32];
} __attribute__((packed));

struct pqvf_upcall_event {
    __u32 dev;
    __u32 pack_id;
    __u64 ino;
    __u32 entry_idx;
    __u32 pid;
    __u8  event_type;   /* 1=verify_miss, 2=tamper_alert, 3=sb_umount */
    __u8  algo_id;
    __u8  tier;
    __u8  pad;
};

/* Eviction-Resilient Verification Cache (eBWS 4-way set-associative on BPF_MAP_TYPE_ARRAY) */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, PQVF_ERVC_SETS);
    __type(key, __u32);
    __type(value, struct pqvf_ervc_bucket);
} pqvf_ervc_array SEC(".maps");

/* Verified pack roots map */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, PQVF_MAX_PACKS);
    __type(key, __u32);
    __type(value, struct pqvf_pack_state);
} pqvf_pack_map SEC(".maps");

/* Ring buffer for asynchronous audit & telemetry alerts */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} pqvf_ringbuf SEC(".maps");

/* Runtime policy counters */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} pqvf_metrics SEC(".maps");

enum {
    METRIC_CACHE_HIT = 0,
    METRIC_CACHE_MISS = 1,
    METRIC_INVALIDATIONS = 2,
    METRIC_PACK_FAST_VERIFY = 3,
    METRIC_UPCALLS = 4,
    METRIC_DENIALS = 5,
};

static __always_inline void inc_metric(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&pqvf_metrics, &idx);
    if (v) __sync_fetch_and_add(v, 1);
}

static __always_inline __u32 ervc_set_index(__u32 dev, __u64 ino) {
    __u64 h = ino ^ ((__u64)dev * 0x9E3779B97F4A7C15ULL);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    return (__u32)(h & (PQVF_ERVC_SETS - 1));
}

static __always_inline __u64 compute_ver_tag(struct inode *inode) {
    __u64 iver = BPF_CORE_READ(inode, i_version.counter);
    __u32 igen = BPF_CORE_READ(inode, i_generation);
    return iver ^ ((__u64)igen * 0x9E3779B97F4A7C15ULL);
}

static __always_inline void invalidate_inode(struct inode *inode) {
    __u32 dev = BPF_CORE_READ(inode, i_sb, s_dev);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u32 sidx = ervc_set_index(dev, ino);
    struct pqvf_ervc_bucket *b = bpf_map_lookup_elem(&pqvf_ervc_array, &sidx);
    if (!b) return;

    #pragma unroll
    for (int w = 0; w < PQVF_ERVC_WAYS; w++) {
        if ((b->ways[w].flags & 1) && b->ways[w].dev == dev && b->ways[w].ino == ino) {
            b->ways[w].flags = 0;
            inc_metric(METRIC_INVALIDATIONS);
        }
    }
}

static __always_inline void ervc_insert_ebws(__u32 dev, __u64 ino, __u64 ver_tag,
                                             __u32 pack_id, __u8 algo_id, __u8 pinned) {
    __u32 sidx = ervc_set_index(dev, ino);
    struct pqvf_ervc_bucket *b = bpf_map_lookup_elem(&pqvf_ervc_array, &sidx);
    if (!b) return;

    int victim = 0;
    __u64 min_score = ~0ULL;

    #pragma unroll
    for (int w = 0; w < PQVF_ERVC_WAYS; w++) {
        struct pqvf_ervc_slot *s = &b->ways[w];
        if (!(s->flags & 1) || (s->dev == dev && s->ino == ino)) {
            victim = w;
            min_score = 0;
            break;
        }
        __u64 score = (__u64)s->freq_score + ((s->flags & 2) ? 64ULL : 0ULL);
        if (score < min_score) {
            min_score = score;
            victim = w;
        }
    }

    struct pqvf_ervc_slot *dst = &b->ways[victim];
    dst->ino        = ino;
    dst->dev        = dev;
    dst->pack_id    = pack_id;
    dst->ver_tag    = ver_tag;
    dst->freq_score = pinned ? 4 : 1;
    dst->epoch      = 1;
    dst->flags      = (__u8)(1 | (pinned ? 2 : 0));
    dst->algo_id    = algo_id;
}

/* Sleepable LSM hook: file_open */
SEC("lsm.s/file_open")
int BPF_PROG(pqvf_file_open, struct file *file) {
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;

    umode_t mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & 0170000) != 0100000) return 0;

    unsigned int fmode = BPF_CORE_READ(file, f_mode);
    if (fmode & FMODE_WRITE) {
        invalidate_inode(inode);
        return 0;
    }

    __u32 dev = BPF_CORE_READ(inode, i_sb, s_dev);
    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u64 cur_ver = compute_ver_tag(inode);
    __u32 sidx = ervc_set_index(dev, ino);

    /* 1. ERVC Fast Path (4-way bounded lookup on BPF_MAP_TYPE_ARRAY) */
    struct pqvf_ervc_bucket *b = bpf_map_lookup_elem(&pqvf_ervc_array, &sidx);
    if (b) {
        #pragma unroll
        for (int w = 0; w < PQVF_ERVC_WAYS; w++) {
            struct pqvf_ervc_slot *s = &b->ways[w];
            if ((s->flags & 1) && s->dev == dev && s->ino == ino) {
                if (s->ver_tag == cur_ver) {
                    if (s->freq_score < 0xFFFFFFF0u) s->freq_score += 2;
                    inc_metric(METRIC_CACHE_HIT);
                    return 0;
                }
                s->flags = 0;
                inc_metric(METRIC_INVALIDATIONS);
                break;
            }
        }
    }

    inc_metric(METRIC_CACHE_MISS);

    /* 2. Slow Path: Read 64-byte inline xattr tag via sleepable BPF kfunc */
    struct pqvf_inline_tag_bpf tag = {};
    struct bpf_dynptr tag_ptr;
    bpf_dynptr_from_mem(&tag, sizeof(tag), 0, &tag_ptr);
    if (bpf_get_file_xattr(file, "security.bpf.pqvf", &tag_ptr) != PQVF_TAG_SIZE) {
        return 0;
    }
    if (tag.magic != PQVF_TAG_MAGIC) {
        inc_metric(METRIC_DENIALS);
        return -13; /* -EACCES */
    }

    /* 3. Check if pack root is already PQC-verified in kernel map */
    __u32 pid_key = tag.pack_id;
    struct pqvf_pack_state *pstate = bpf_map_lookup_elem(&pqvf_pack_map, &pid_key);
    if (pstate && pstate->verified) {
        ervc_insert_ebws(dev, ino, cur_ver, tag.pack_id, tag.algo_id, (tag.tier == 1));
        inc_metric(METRIC_PACK_FAST_VERIFY);
        return 0;
    }

    /* 4. Unverified pack: emit async audit event (sync admission via fanotify FAN_OPEN_PERM) */
    struct pqvf_upcall_event *ev = bpf_ringbuf_reserve(&pqvf_ringbuf, sizeof(*ev), 0);
    if (ev) {
        ev->dev        = dev;
        ev->pack_id    = tag.pack_id;
        ev->ino        = ino;
        ev->entry_idx  = tag.entry_idx;
        ev->pid        = bpf_get_current_pid_tgid() >> 32;
        ev->event_type = 1;
        ev->algo_id    = tag.algo_id;
        ev->tier       = tag.tier;
        ev->pad        = 0;
        bpf_ringbuf_submit(ev, 0);
        inc_metric(METRIC_UPCALLS);
    }
    return 0;
}

/* Security Invariant Hooks: Immediate cache invalidation on any metadata/data mutation */
SEC("lsm/inode_setattr")
int BPF_PROG(pqvf_inode_setattr, struct dentry *dentry, struct iattr *attr) {
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (inode) invalidate_inode(inode);
    return 0;
}

SEC("lsm/inode_setxattr")
int BPF_PROG(pqvf_inode_setxattr, struct mnt_idmap *idmap, struct dentry *dentry,
             const char *name, const void *value, size_t size, int flags) {
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (inode) invalidate_inode(inode);
    return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(pqvf_inode_rename, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry) {
    struct inode *old_ino = BPF_CORE_READ(old_dentry, d_inode);
    struct inode *new_ino = BPF_CORE_READ(new_dentry, d_inode);
    if (old_ino) invalidate_inode(old_ino);
    if (new_ino) invalidate_inode(new_ino);
    return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(pqvf_inode_unlink, struct inode *dir, struct dentry *dentry) {
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (inode) invalidate_inode(inode);
    return 0;
}

SEC("lsm/sb_umount")
int BPF_PROG(pqvf_sb_umount, struct vfsmount *mnt, int flags) {
    struct pqvf_upcall_event *ev = bpf_ringbuf_reserve(&pqvf_ringbuf, sizeof(*ev), 0);
    if (ev) {
        ev->dev        = BPF_CORE_READ(mnt, mnt_sb, s_dev);
        ev->pack_id    = 0;
        ev->ino        = 0;
        ev->entry_idx  = 0;
        ev->pid        = bpf_get_current_pid_tgid() >> 32;
        ev->event_type = 3;
        ev->algo_id    = 0;
        ev->tier       = 0;
        ev->pad        = 0;
        bpf_ringbuf_submit(ev, 0);
    }
    return 0;
}

#endif /* __BPF__ */
