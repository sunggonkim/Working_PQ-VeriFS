#define _GNU_SOURCE
#include "pqverifs.h"

#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>
#include <linux/fs.h>

uint32_t pqvf_get_inode_gen(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    long gen = 0;
    if (ioctl(fd, FS_IOC_GETVERSION, &gen) != 0) gen = 0;
    close(fd);
    return (uint32_t)gen;
}

void pqvf_compute_evm_hash128(const struct stat *st, uint32_t i_gen, uint8_t out[PQVF_META_HASH_SIZE]) {
    struct __attribute__((packed)) {
        uint64_t ino;
        uint64_t size;
        uint32_t uid;
        uint32_t gid;
        uint32_t mode;
        uint32_t i_gen;
    } meta;
    meta.ino   = (uint64_t)st->st_ino;
    meta.size  = (uint64_t)st->st_size;
    meta.uid   = (uint32_t)st->st_uid;
    meta.gid   = (uint32_t)st->st_gid;
    meta.mode  = (uint32_t)(st->st_mode & 07777u);
    meta.i_gen = i_gen;

    uint8_t h[PQVF_HASH_SIZE];
    pqvf_sha256_buf((const uint8_t *)&meta, sizeof(meta), h);
    memcpy(out, h, PQVF_META_HASH_SIZE);
}

uint64_t pqvf_evm_prefix64(const uint8_t meta_hash[PQVF_META_HASH_SIZE]) {
    uint64_t out = 0;
    memcpy(&out, meta_hash, sizeof(out));
    return out;
}

void pqvf_hash_path128(const char *path, uint8_t out[PQVF_META_HASH_SIZE]) {
    uint8_t h[PQVF_HASH_SIZE];
    pqvf_sha256_buf((const uint8_t *)path, strlen(path), h);
    memcpy(out, h, PQVF_META_HASH_SIZE);
}

uint32_t pqvf_tag_compute_crc(const pqvf_inline_tag_t *tag) {
    pqvf_inline_tag_t copy = *tag;
    copy.tag_crc32 = 0;
    return pqvf_crc32(&copy, sizeof(copy));
}

pqvf_err_t pqvf_tag_write(const char *path, const char *xattr_name, const pqvf_inline_tag_t *tag) {
    if (!path || !tag) return PQVF_ERR_INVALID_ARG;
    const char *name = xattr_name ? xattr_name : PQVF_XATTR_NAME_USER;
    if (setxattr(path, name, tag, sizeof(*tag), 0) != 0) {
        return PQVF_ERR_XATTR;
    }
    return PQVF_OK;
}

pqvf_err_t pqvf_tag_read(const char *path, const char *xattr_name, pqvf_inline_tag_t *tag_out) {
    if (!path || !tag_out) return PQVF_ERR_INVALID_ARG;
    const char *name = xattr_name ? xattr_name : PQVF_XATTR_NAME_USER;
    ssize_t n = getxattr(path, name, tag_out, sizeof(*tag_out));
    if (n != (ssize_t)sizeof(*tag_out)) {
        return PQVF_ERR_XATTR;
    }
    return pqvf_tag_validate(tag_out);
}

pqvf_err_t pqvf_tag_validate(const pqvf_inline_tag_t *tag) {
    if (!tag) return PQVF_ERR_INVALID_ARG;
    if (tag->magic != PQVF_TAG_MAGIC || tag->version != PQVF_FORMAT_VERSION) {
        return PQVF_ERR_BAD_MAGIC;
    }
    if (tag->algo_id >= PQVF_ALGO_COUNT) {
        return PQVF_ERR_TAG_CORRUPT;
    }
    uint32_t expected = pqvf_tag_compute_crc(tag);
    if (expected != tag->tag_crc32) {
        return PQVF_ERR_TAG_CORRUPT;
    }
    return PQVF_OK;
}
