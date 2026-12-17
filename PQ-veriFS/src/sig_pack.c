#define _GNU_SOURCE
#include "pqverifs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>

static uint64_t stat_ver_tag(const struct stat *st) {
    uint64_t m = (uint64_t)st->st_mtim.tv_sec * 1000000000ULL + (uint64_t)st->st_mtim.tv_nsec;
    uint64_t c = (uint64_t)st->st_ctim.tv_sec * 1000000000ULL + (uint64_t)st->st_ctim.tv_nsec;
    return m ^ (c * 0x9E3779B97F4A7C15ULL);
}

static uint32_t pack_header_crc(const pqvf_pack_header_t *hdr) {
    pqvf_pack_header_t copy = *hdr;
    copy.header_crc32 = 0;
    return pqvf_crc32(&copy, sizeof(copy));
}

static void build_sign_payload(const pqvf_pack_header_t *hdr, uint8_t out[48]) {
    memset(out, 0, 48);
    memcpy(out + 0,  &hdr->magic, 4);
    out[4] = hdr->version;
    out[5] = hdr->algo_id;
    out[6] = hdr->tier;
    out[7] = hdr->flags;
    memcpy(out + 8,  &hdr->pack_id, 4);
    memcpy(out + 12, &hdr->num_entries, 4);
    memcpy(out + 16, hdr->merkle_root, PQVF_HASH_SIZE);
}

pqvf_err_t pqvf_pack_path(const char *pack_dir, uint32_t pack_id, pqvf_tier_t tier,
                          char *out_buf, size_t out_len) {
    if (!pack_dir || !out_buf || out_len < 32) return PQVF_ERR_INVALID_ARG;
    const char *prefix = (tier == PQVF_TIER_STATIC_PACK) ? "pack" : "dyn";
    const char *ext    = (tier == PQVF_TIER_STATIC_PACK) ? "pqpk" : "pqdl";
    int n = snprintf(out_buf, out_len, "%s/%s_%06u.%s", pack_dir, prefix, pack_id, ext);
    if (n < 0 || (size_t)n >= out_len) return PQVF_ERR_INVALID_ARG;
    return PQVF_OK;
}

static pqvf_err_t write_all_sync(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, p + done, len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return PQVF_ERR_IO;
        }
        done += (size_t)w;
    }
    return PQVF_OK;
}

pqvf_err_t pqvf_pack_create(const char *pack_dir,
                            uint32_t pack_id,
                            pqvf_tier_t tier,
                            bool use_fsverity,
                            const pqvf_keypair_t *kp,
                            const char *const *file_paths,
                            uint32_t num_files,
                            const char *xattr_name,
                            uint64_t *bytes_written_out) {
    if (!pack_dir || !kp || !file_paths || num_files == 0) return PQVF_ERR_INVALID_ARG;

    pqvf_pack_entry_t *entries = calloc(num_files, sizeof(pqvf_pack_entry_t));
    pqvf_inline_tag_t *tags    = calloc(num_files, sizeof(pqvf_inline_tag_t));
    uint8_t *sig_buf           = malloc(PQVF_MAX_SIG_SIZE);
    if (!entries || !tags || !sig_buf) {
        free(entries); free(tags); free(sig_buf);
        return PQVF_ERR_NO_MEM;
    }

    uint8_t tag_flags = PQVF_FLAG_EVM_BOUND |
                        (use_fsverity ? PQVF_FLAG_FSVERITY : 0u) |
                        (tier == PQVF_TIER_DYNAMIC_LOG ? PQVF_FLAG_DYNAMIC : 0u);

    for (uint32_t i = 0; i < num_files; i++) {
        struct stat st;
        if (stat(file_paths[i], &st) != 0) {
            free(entries); free(tags); free(sig_buf);
            return PQVF_ERR_IO;
        }

        uint8_t digest[PQVF_HASH_SIZE];
        pqvf_err_t herr = use_fsverity
            ? pqvf_fsverity_root_file(file_paths[i], digest, NULL)
            : pqvf_sha256_file(file_paths[i], digest, NULL);
        if (herr != PQVF_OK) {
            free(entries); free(tags); free(sig_buf);
            return herr;
        }

        uint32_t igen = pqvf_get_inode_gen(file_paths[i]);
        uint64_t meta_pfx = pqvf_compute_evm_prefix64(&st, igen);

        entries[i].ino       = (uint64_t)st.st_ino;
        entries[i].file_size = (uint64_t)st.st_size;
        entries[i].uid       = (uint32_t)st.st_uid;
        entries[i].gid       = (uint32_t)st.st_gid;
        entries[i].mode      = (uint32_t)(st.st_mode & 07777u);
        entries[i].i_gen     = igen;
        pqvf_hash_path256(file_paths[i], entries[i].path_hash);
        memcpy(entries[i].digest, digest, PQVF_HASH_SIZE);

        tags[i].magic           = PQVF_TAG_MAGIC;
        tags[i].version         = PQVF_FORMAT_VERSION;
        tags[i].algo_id         = (uint8_t)pqvf_keypair_algo(kp);
        tags[i].tier            = (uint8_t)tier;
        tags[i].flags           = tag_flags;
        tags[i].pack_id         = pack_id;
        tags[i].entry_idx       = i;
        tags[i].evm_meta_prefix = meta_pfx;
        tags[i].file_size_lo    = (uint32_t)(st.st_size & 0xFFFFFFFFu);
        memcpy(tags[i].digest, digest, PQVF_HASH_SIZE);
        tags[i].tag_crc32       = pqvf_tag_compute_crc(&tags[i]);
    }

    pqvf_pack_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = (tier == PQVF_TIER_STATIC_PACK) ? PQVF_PACK_MAGIC : PQVF_DYN_MAGIC;
    hdr.version     = PQVF_FORMAT_VERSION;
    hdr.algo_id     = (uint8_t)pqvf_keypair_algo(kp);
    hdr.tier        = (uint8_t)tier;
    hdr.flags       = tag_flags;
    hdr.pack_id     = pack_id;
    hdr.num_entries = num_files;
    hdr.created_ns  = pqvf_now_ns();

    pqvf_err_t merr = pqvf_merkle_compute_root(entries, num_files, hdr.merkle_root);
    if (merr != PQVF_OK) {
        free(entries); free(tags); free(sig_buf);
        return merr;
    }

    uint8_t sign_payload[48];
    build_sign_payload(&hdr, sign_payload);
    size_t sig_len = PQVF_MAX_SIG_SIZE;
    pqvf_err_t serr = pqvf_sign(kp, sign_payload, sizeof(sign_payload), sig_buf, &sig_len);
    if (serr != PQVF_OK) {
        free(entries); free(tags); free(sig_buf);
        return serr;
    }
    hdr.sig_len      = (uint32_t)sig_len;
    hdr.header_crc32 = pack_header_crc(&hdr);

    size_t raw_size = sizeof(hdr) + (size_t)num_files * sizeof(pqvf_pack_entry_t) + sig_len;
    size_t aligned_size = ((raw_size + PQVF_FLASH_PAGE_SIZE - 1) / PQVF_FLASH_PAGE_SIZE) * PQVF_FLASH_PAGE_SIZE;

    uint8_t *pack_buf = calloc(1, aligned_size);
    if (!pack_buf) {
        free(entries); free(tags); free(sig_buf);
        return PQVF_ERR_NO_MEM;
    }

    size_t off = 0;
    memcpy(pack_buf + off, &hdr, sizeof(hdr));
    off += sizeof(hdr);
    memcpy(pack_buf + off, entries, (size_t)num_files * sizeof(pqvf_pack_entry_t));
    off += (size_t)num_files * sizeof(pqvf_pack_entry_t);
    memcpy(pack_buf + off, sig_buf, sig_len);

    char final_path[512], tmp_path[540];
    pqvf_pack_path(pack_dir, pack_id, tier, final_path, sizeof(final_path));
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", final_path);

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        free(pack_buf); free(entries); free(tags); free(sig_buf);
        return PQVF_ERR_IO;
    }
    pqvf_err_t werr = write_all_sync(fd, pack_buf, aligned_size);
    if (werr == PQVF_OK) {
        fdatasync(fd);
    }
    close(fd);

    if (werr != PQVF_OK || rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        free(pack_buf); free(entries); free(tags); free(sig_buf);
        return PQVF_ERR_IO;
    }

    for (uint32_t i = 0; i < num_files; i++) {
        pqvf_err_t terr = pqvf_tag_write(file_paths[i], xattr_name, &tags[i]);
        if (terr != PQVF_OK) {
            free(pack_buf); free(entries); free(tags); free(sig_buf);
            return terr;
        }
    }

    if (bytes_written_out) {
        *bytes_written_out = aligned_size;
    }

    free(pack_buf);
    free(entries);
    free(tags);
    free(sig_buf);
    return PQVF_OK;
}

static bool verify_leaf_binding(const pqvf_pack_entry_t *leaf, const struct stat *st,
                                uint32_t i_gen, const uint8_t cur_path256[PQVF_HASH_SIZE],
                                const uint8_t cur_digest[PQVF_HASH_SIZE]) {
    if (leaf->ino != (uint64_t)st->st_ino) return false;
    if (leaf->file_size != (uint64_t)st->st_size) return false;
    if (leaf->uid != (uint32_t)st->st_uid) return false;
    if (leaf->gid != (uint32_t)st->st_gid) return false;
    if (leaf->mode != (uint32_t)(st->st_mode & 07777u)) return false;
    if (leaf->i_gen != i_gen) return false;
    if (memcmp(leaf->path_hash, cur_path256, PQVF_HASH_SIZE) != 0) return false;
    if (memcmp(leaf->digest, cur_digest, PQVF_HASH_SIZE) != 0) return false;
    return true;
}

static inline void finalize_res_timing(pqvf_verify_result_t *res, uint64_t t0) {
    res->elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
    double accounted = res->io_tag_us + res->hash_us + res->pack_io_us + res->merkle_us + res->pqc_us;
    res->meta_vfs_us = (res->elapsed_us > accounted) ? (res->elapsed_us - accounted) : 0.0;
}

pqvf_err_t pqvf_verify_file(const char *pack_dir,
                            const char *file_path,
                            const char *xattr_name,
                            const pqvf_keypair_t *kp,
                            pqvf_vcache_t *vc,
                            bool batch_prefill_siblings,
                            pqvf_verify_result_t *res_out) {
    uint64_t t0 = pqvf_now_ns();
    pqvf_verify_result_t res;
    memset(&res, 0, sizeof(res));

    if (!pack_dir || !file_path || !kp) {
        res.status = PQVF_ERR_INVALID_ARG;
        if (res_out) *res_out = res;
        return res.status;
    }

    struct stat st;
    if (stat(file_path, &st) != 0) {
        res.status = PQVF_ERR_IO;
        if (res_out) *res_out = res;
        return res.status;
    }

    uint32_t dev = (uint32_t)st.st_dev;
    uint64_t ino = (uint64_t)st.st_ino;
    uint64_t ver_tag = stat_ver_tag(&st);

    /* 1. Fast Path: Eviction-Resilient Verification Cache (ERVC) */
    if (vc && pqvf_vcache_lookup(vc, dev, ino, ver_tag)) {
        res.status = PQVF_OK;
        res.cache_hit = true;
        res.elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
        if (res_out) *res_out = res;
        return PQVF_OK;
    }

    /* 2. Read 64-byte inline xattr binding tag (no external block I/O) */
    uint64_t t_tag0 = pqvf_now_ns();
    pqvf_inline_tag_t tag;
    pqvf_err_t err = pqvf_tag_read(file_path, xattr_name, &tag);
    res.io_tag_us = (double)(pqvf_now_ns() - t_tag0) / 1000.0;
    if (err != PQVF_OK) {
        res.status = err;
        res.elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
        if (res_out) *res_out = res;
        return err;
    }
    res.pack_id = tag.pack_id;

    /* 3. Fast Level-1 64-bit EVM metadata pre-filter + full 256-bit path hash */
    uint32_t i_gen = pqvf_get_inode_gen(file_path);
    uint64_t cur_meta_pfx = pqvf_compute_evm_prefix64(&st, i_gen);
    if (tag.flags & PQVF_FLAG_EVM_BOUND) {
        if (cur_meta_pfx != tag.evm_meta_prefix) {
            res.status = PQVF_ERR_EVM_MISMATCH;
            finalize_res_timing(&res, t0);
            if (res_out) *res_out = res;
            return res.status;
        }
    }
    uint8_t cur_path256[PQVF_HASH_SIZE];
    pqvf_hash_path256(file_path, cur_path256);

    /* 4. Verify file data digest (HW SHA-256 or 4KB fs-verity Merkle root) */
    uint64_t t_h0 = pqvf_now_ns();
    uint8_t cur_digest[PQVF_HASH_SIZE];
    uint64_t hashed_bytes = 0;
    if (tag.flags & PQVF_FLAG_FSVERITY) {
        err = pqvf_fsverity_root_file(file_path, cur_digest, &hashed_bytes);
    } else {
        err = pqvf_sha256_file(file_path, cur_digest, &hashed_bytes);
    }
    res.hash_us = (double)(pqvf_now_ns() - t_h0) / 1000.0;
    if (vc) vc->stats.hash_bytes += hashed_bytes;
    if (err != PQVF_OK) {
        res.status = err;
        res.elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
        if (res_out) *res_out = res;
        return err;
    }
    if (memcmp(cur_digest, tag.digest, PQVF_HASH_SIZE) != 0) {
        res.status = PQVF_ERR_DIGEST_MISMATCH;
        res.elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
        if (res_out) *res_out = res;
        return res.status;
    }

    /* 5A. Amortized Sibling Path: match full 96B leaf (raw POSIX+i_gen + 256b path_hash + 256b digest) */
    const pqvf_pack_entry_t *cached_leaf = vc
        ? pqvf_vcache_get_pack_entry(vc, tag.pack_id, tag.tier, tag.entry_idx)
        : NULL;
    if (cached_leaf) {
        if (!verify_leaf_binding(cached_leaf, &st, i_gen, cur_path256, cur_digest)) {
            res.status = PQVF_ERR_MERKLE_MISMATCH;
            finalize_res_timing(&res, t0);
            if (res_out) *res_out = res;
            return res.status;
        }
        pqvf_vcache_insert(vc, dev, ino, ver_tag, tag.pack_id, (pqvf_algo_t)tag.algo_id,
                           (tag.tier == PQVF_TIER_STATIC_PACK));
        res.status = PQVF_OK;
        finalize_res_timing(&res, t0);
        if (res_out) *res_out = res;
        return PQVF_OK;
    }

    /* 5B. Cold Pack Path: Sequential read of 4KB-aligned pack + Merkle + single PQC verify */
    uint64_t t_pio0 = pqvf_now_ns();
    char ppath[512];
    pqvf_pack_path(pack_dir, tag.pack_id, (pqvf_tier_t)tag.tier, ppath, sizeof(ppath));

    int fd = open(ppath, O_RDONLY);
    if (fd < 0) {
        res.status = PQVF_ERR_PACK_NOT_FOUND;
        res.elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
        if (res_out) *res_out = res;
        return res.status;
    }
    struct stat pst;
    if (fstat(fd, &pst) != 0 || pst.st_size < (off_t)sizeof(pqvf_pack_header_t)) {
        close(fd);
        res.status = PQVF_ERR_PACK_CORRUPT;
        res.elapsed_us = (double)(pqvf_now_ns() - t0) / 1000.0;
        if (res_out) *res_out = res;
        return res.status;
    }

    size_t psize = (size_t)pst.st_size;
    uint8_t *pbuf = malloc(psize);
    if (!pbuf) {
        close(fd);
        res.status = PQVF_ERR_NO_MEM;
        if (res_out) *res_out = res;
        return res.status;
    }

    size_t got = 0;
    while (got < psize) {
        ssize_t r = read(fd, pbuf + got, psize - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    res.pack_io_us = (double)(pqvf_now_ns() - t_pio0) / 1000.0;
    res.pack_loaded = true;
    if (vc) vc->stats.pack_reads++;

    if (got < sizeof(pqvf_pack_header_t)) {
        free(pbuf);
        res.status = PQVF_ERR_PACK_CORRUPT;
        if (res_out) *res_out = res;
        return res.status;
    }

    pqvf_pack_header_t hdr;
    memcpy(&hdr, pbuf, sizeof(hdr));
    uint32_t expected_magic = (tag.tier == PQVF_TIER_STATIC_PACK) ? PQVF_PACK_MAGIC : PQVF_DYN_MAGIC;
    if (hdr.magic != expected_magic ||
        hdr.version != PQVF_FORMAT_VERSION ||
        hdr.pack_id != tag.pack_id ||
        hdr.header_crc32 != pack_header_crc(&hdr)) {
        free(pbuf);
        res.status = PQVF_ERR_PACK_CORRUPT;
        if (res_out) *res_out = res;
        return res.status;
    }

    size_t entries_bytes = (size_t)hdr.num_entries * sizeof(pqvf_pack_entry_t);
    if (tag.entry_idx >= hdr.num_entries ||
        sizeof(hdr) + entries_bytes + hdr.sig_len > got) {
        free(pbuf);
        res.status = PQVF_ERR_PACK_CORRUPT;
        if (res_out) *res_out = res;
        return res.status;
    }

    const pqvf_pack_entry_t *entries = (const pqvf_pack_entry_t *)(pbuf + sizeof(hdr));
    const uint8_t *sig_ptr = pbuf + sizeof(hdr) + entries_bytes;

    /* Full 96-byte leaf binding check (raw POSIX+i_gen + 256-bit path_hash + 256-bit content digest) */
    if (!verify_leaf_binding(&entries[tag.entry_idx], &st, i_gen, cur_path256, cur_digest)) {
        free(pbuf);
        res.status = PQVF_ERR_MERKLE_MISMATCH;
        if (res_out) *res_out = res;
        return res.status;
    }

    /* Verify Merkle root of entries */
    uint64_t t_m0 = pqvf_now_ns();
    err = pqvf_merkle_verify_entry(entries, hdr.num_entries, tag.entry_idx, hdr.merkle_root);
    res.merkle_us = (double)(pqvf_now_ns() - t_m0) / 1000.0;
    if (vc) vc->stats.merkle_verifies++;
    if (err != PQVF_OK) {
        free(pbuf);
        res.status = err;
        if (res_out) *res_out = res;
        return err;
    }

    /* Verify PQC/Hybrid signature ONCE per pack */
    uint64_t t_p0 = pqvf_now_ns();
    uint8_t sign_payload[48];
    build_sign_payload(&hdr, sign_payload);
    err = pqvf_verify(kp, sign_payload, sizeof(sign_payload), sig_ptr, hdr.sig_len);
    res.pqc_us = (double)(pqvf_now_ns() - t_p0) / 1000.0;
    if (vc) vc->stats.pqc_verifies++;
    res.pqc_verified = true;
    if (err != PQVF_OK) {
        free(pbuf);
        res.status = err;
        if (res_out) *res_out = res;
        return err;
    }

    if (vc) {
        if (batch_prefill_siblings) {
            pqvf_vcache_store_verified_pack(vc, tag.pack_id, tag.tier, tag.algo_id,
                                            entries, hdr.num_entries);
            if (hdr.num_entries > 1) {
                res.siblings_prefilled = hdr.num_entries - 1;
                vc->stats.batch_prefills += res.siblings_prefilled;
            }
        }
        pqvf_vcache_insert(vc, dev, ino, ver_tag, tag.pack_id, (pqvf_algo_t)tag.algo_id,
                           (tag.tier == PQVF_TIER_STATIC_PACK));
    }

    free(pbuf);
    res.status = PQVF_OK;
    finalize_res_timing(&res, t0);
    if (res_out) *res_out = res;
    return PQVF_OK;
}
