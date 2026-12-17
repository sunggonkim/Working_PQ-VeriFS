#ifndef PQVERIFS_H
#define PQVERIFS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/stat.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * PQ-VeriFS Constants & Format Definitions
 * ============================================================================ */

#define PQVF_TAG_MAGIC          0x46565150u /* 'PQVF' little-endian */
#define PQVF_PACK_MAGIC         0x4B505150u /* 'PQPK' little-endian */
#define PQVF_DYN_MAGIC          0x4C445150u /* 'PQDL' little-endian */
#define PQVF_FORMAT_VERSION     2u
#define PQVF_FLASH_PAGE_SIZE    4096u
/*
 * Linux kernel fs/bpf_fs_kfuncs.c restricts bpf_get_file_xattr() to "user." or
 * "security.bpf." prefixes. Using "security.bpf.pqvf" (suffix "bpf.pqvf" = 8 B)
 * occupies 4B hdr + 24B entry + 4B term + 64B val = 96B exact inside a 256B ext4 inode
 * (0 B free; co-existing with SELinux/capabilities requires ext4-512B).
 */
#define PQVF_XATTR_NAME_USER    "user.pqvf"
#define PQVF_XATTR_NAME_SEC     "security.bpf.pqvf"
#define PQVF_MAX_SIG_SIZE       32768u      /* Fits SLH-DSA-128f (17088B) & Hybrid */
#define PQVF_HASH_SIZE          32u         /* SHA-256 digest size */
#define PQVF_META_HASH_SIZE     16u         /* 128-bit metadata/path digest in Merkle leaf */

/* Tag flags */
#define PQVF_FLAG_FSVERITY      (1u << 0)   /* Digest is 4KB-chunked Merkle root */
#define PQVF_FLAG_EVM_BOUND     (1u << 1)   /* Tag binds core inode metadata */
#define PQVF_FLAG_DYNAMIC       (1u << 2)   /* Stored in dynamic append-only log */

/* Supported signature algorithms */
typedef enum {
    PQVF_ALGO_ECDSA_P256          = 0,
    PQVF_ALGO_RSA_2048            = 1,
    PQVF_ALGO_ML_DSA_44           = 2,
    PQVF_ALGO_ML_DSA_65           = 3,
    PQVF_ALGO_ML_DSA_87           = 4,
    PQVF_ALGO_SLH_DSA_128S        = 5,
    PQVF_ALGO_SLH_DSA_128F        = 6,
    PQVF_ALGO_HYBRID_ECDSA_MLDSA65 = 7,
    PQVF_ALGO_COUNT               = 8
} pqvf_algo_t;

/* Storage tier */
typedef enum {
    PQVF_TIER_STATIC_PACK  = 0,
    PQVF_TIER_DYNAMIC_LOG  = 1
} pqvf_tier_t;

/* ERVC replacement policy */
typedef enum {
    PQVF_EVICT_EBWS = 0,   /* Adaptive working-set frequency pinning + aging */
    PQVF_EVICT_LRU  = 1    /* Pure recency (LRU) baseline */
} pqvf_evict_policy_t;

/* Error / status codes */
typedef enum {
    PQVF_OK                     = 0,
    PQVF_ERR_INVALID_ARG        = -1,
    PQVF_ERR_IO                 = -2,
    PQVF_ERR_NO_MEM             = -3,
    PQVF_ERR_CRYPTO             = -4,
    PQVF_ERR_XATTR              = -5,
    PQVF_ERR_BAD_MAGIC          = -6,
    PQVF_ERR_TAG_CORRUPT        = -7,
    PQVF_ERR_EVM_MISMATCH       = -8,
    PQVF_ERR_DIGEST_MISMATCH    = -9,
    PQVF_ERR_MERKLE_MISMATCH    = -10,
    PQVF_ERR_SIG_INVALID        = -11,
    PQVF_ERR_PACK_NOT_FOUND     = -12,
    PQVF_ERR_PACK_CORRUPT       = -13
} pqvf_err_t;

/*
 * Inline-Pinned Binding Tag (EXACTLY 64 bytes).
 * Fits completely inside a 256-byte ext4 inode's 96-byte inline xattr area
 * (32B xattr header+entry for "security.bpf.pqvf" + 64B value = 96B exact),
 * eliminating external 4 KB xattr blocks, ea_inode allocations, and ENOSPC.
 * Full raw metadata & 128-bit metadata digest are authenticated in pqvf_pack_entry_t.
 */
typedef struct __attribute__((packed)) {
    uint32_t magic;                 /*  4B: PQVF_TAG_MAGIC */
    uint8_t  version;               /*  1B: PQVF_FORMAT_VERSION */
    uint8_t  algo_id;               /*  1B: pqvf_algo_t */
    uint8_t  tier;                  /*  1B: pqvf_tier_t */
    uint8_t  flags;                 /*  1B: PQVF_FLAG_* */
    uint32_t pack_id;               /*  4B: Pack segment or dynamic log ID */
    uint32_t entry_idx;             /*  4B: Leaf index inside pack */
    uint64_t evm_meta_prefix;       /*  8B: Fast 64-bit pre-filter of 128-bit meta hash */
    uint32_t file_size_lo;          /*  4B: Lower 32 bits of file size */
    uint32_t tag_crc32;             /*  4B: CRC32 over all fields except tag_crc32 */
    uint8_t  digest[PQVF_HASH_SIZE];/* 32B: 256-bit SHA-256 or fs-verity Merkle root */
} pqvf_inline_tag_t;

_Static_assert(sizeof(pqvf_inline_tag_t) == 64, "pqvf_inline_tag_t must be exactly 64 bytes");

/*
 * Pack Entry stored sequentially inside a flash-aligned signature pack (96 bytes).
 * Contains raw POSIX metadata (ino, size, uid, gid, mode, i_gen) plus 128-bit
 * metadata/path digests and 256-bit content digest, hashed under 256-bit SHA-256
 * Merkle leaves to avoid 64-bit birthday/Grover weakest-link vulnerabilities.
 */
typedef struct __attribute__((packed)) {
    uint64_t ino;                            /*  8B: File inode number */
    uint64_t file_size;                      /*  8B: Full 64-bit file size */
    uint32_t uid;                            /*  4B: Owner UID */
    uint32_t gid;                            /*  4B: Owner GID */
    uint32_t mode;                           /*  4B: File permission bits */
    uint32_t i_gen;                          /*  4B: Inode generation (FS_IOC_GETVERSION) */
    uint8_t  evm_meta_hash[PQVF_META_HASH_SIZE]; /* 16B: 128-bit metadata digest */
    uint8_t  path_hash[PQVF_META_HASH_SIZE];     /* 16B: 128-bit path digest */
    uint8_t  digest[PQVF_HASH_SIZE];         /* 32B: 256-bit file SHA-256 / fs-verity root */
} pqvf_pack_entry_t;

_Static_assert(sizeof(pqvf_pack_entry_t) == 96, "pqvf_pack_entry_t must be exactly 96 bytes");

/*
 * Flash-Aligned Sequential Pack Header (64 bytes).
 */
typedef struct __attribute__((packed)) {
    uint32_t magic;                 /*  4B: PQVF_PACK_MAGIC or PQVF_DYN_MAGIC */
    uint8_t  version;               /*  1B */
    uint8_t  algo_id;               /*  1B */
    uint8_t  tier;                  /*  1B */
    uint8_t  flags;                 /*  1B */
    uint32_t pack_id;               /*  4B */
    uint32_t num_entries;           /*  4B */
    uint32_t sig_len;               /*  4B */
    uint32_t header_crc32;          /*  4B: CRC32 over header (with this field=0) */
    uint64_t created_ns;            /*  8B: Creation timestamp / sequence */
    uint8_t  merkle_root[PQVF_HASH_SIZE]; /* 32B: Merkle root over 96B leaf entries */
} pqvf_pack_header_t;

_Static_assert(sizeof(pqvf_pack_header_t) == 64, "pqvf_pack_header_t must be exactly 64 bytes");

/*
 * Compact Eviction-Resilient Verification Cache (ERVC) Entry (32 bytes).
 * Unified version tag (ver_tag): i_version^hash(i_generation) in kernel BPF LSM,
 * or mtime_ns^hash(ctime_ns) in user-space prototype.
 */
typedef struct __attribute__((packed)) {
    uint64_t ino;                   /*  8B */
    uint32_t dev;                   /*  4B */
    uint32_t pack_id;               /*  4B */
    uint64_t ver_tag;               /*  8B: Unified inode change-version tag */
    uint32_t score_or_ts;           /*  4B: eBWS freq_score or LRU logical timestamp */
    uint16_t epoch;                 /*  2B */
    uint8_t  flags;                 /*  1B: bit0=valid, bit1=pinned */
    uint8_t  algo_id;               /*  1B */
} pqvf_vcache_entry_t;

_Static_assert(sizeof(pqvf_vcache_entry_t) == 32, "pqvf_vcache_entry_t must be exactly 32 bytes");

#define PQVF_VCACHE_VALID   (1u << 0)
#define PQVF_VCACHE_PINNED  (1u << 1)

/* Opaque keypair handle */
typedef struct pqvf_keypair pqvf_keypair_t;

/* Verification Cache statistics */
typedef struct {
    uint64_t lookups;
    uint64_t hits;
    uint64_t misses;
    uint64_t inserts;
    uint64_t evictions;
    uint64_t invalidations;
    uint64_t batch_prefills;
    uint64_t pqc_verifies;
    uint64_t pack_reads;
    uint64_t merkle_verifies;
    uint64_t hash_bytes;
} pqvf_stats_t;

/* Cached authenticated pack entries (bounded fixed-size ring) */
typedef struct {
    uint32_t pack_id;
    uint32_t num_entries;
    uint8_t  tier;
    uint8_t  algo_id;
    bool     valid;
    pqvf_pack_entry_t *entries;
} pqvf_pack_cache_slot_t;

/* Verification Cache handle */
typedef struct {
    pqvf_vcache_entry_t *entries;
    size_t capacity;                /* Number of 32-byte slots (power of 2) */
    size_t count;                   /* Active entries */
    pqvf_evict_policy_t policy;     /* eBWS frequency pinning vs Pure LRU */
    uint32_t logical_clock;         /* Monotonic clock for LRU policy */
    uint64_t ops_since_decay;
    uint64_t decay_interval;        /* eBWS frequency aging interval */
    uint16_t current_epoch;
    pqvf_pack_cache_slot_t *pack_cache;
    size_t pack_cache_cap;
    size_t pack_cache_next;
    pqvf_stats_t stats;
} pqvf_vcache_t;

/* Verification result detail (including per-phase nanosecond breakdown) */
typedef struct {
    pqvf_err_t status;
    bool cache_hit;
    bool pqc_verified;
    bool pack_loaded;
    uint32_t pack_id;
    uint32_t siblings_prefilled;
    double io_tag_us;
    double hash_us;
    double pack_io_us;
    double merkle_us;
    double pqc_us;
    double elapsed_us;
} pqvf_verify_result_t;

/* ============================================================================
 * Crypto API (src/crypto.c)
 * ============================================================================ */

const char *pqvf_algo_name(pqvf_algo_t algo);
int pqvf_algo_from_name(const char *name, pqvf_algo_t *out);
uint32_t pqvf_crc32(const void *data, size_t len);
uint64_t pqvf_now_ns(void);

pqvf_err_t pqvf_keypair_generate(pqvf_algo_t algo, pqvf_keypair_t **out);
void pqvf_keypair_free(pqvf_keypair_t *kp);
pqvf_algo_t pqvf_keypair_algo(const pqvf_keypair_t *kp);
pqvf_err_t pqvf_keypair_sizes(const pqvf_keypair_t *kp, size_t *pub_len, size_t *priv_len, size_t *sig_max_len);

pqvf_err_t pqvf_sign(const pqvf_keypair_t *kp,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t *sig_out, size_t *sig_len_io);

pqvf_err_t pqvf_verify(const pqvf_keypair_t *kp,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len);

pqvf_err_t pqvf_sha256_buf(const uint8_t *data, size_t len, uint8_t out[PQVF_HASH_SIZE]);
pqvf_err_t pqvf_sha3_256_buf(const uint8_t *data, size_t len, uint8_t out[PQVF_HASH_SIZE]);
pqvf_err_t pqvf_sha256_file(const char *path, uint8_t out[PQVF_HASH_SIZE], uint64_t *bytes_out);
pqvf_err_t pqvf_fsverity_root_file(const char *path, uint8_t root_out[PQVF_HASH_SIZE], uint64_t *bytes_out);
pqvf_err_t pqvf_fsverity_verify_page(const char *path, uint64_t page_idx,
                                     const uint8_t expected_root[PQVF_HASH_SIZE]);

/* ============================================================================
 * Merkle Tree API (src/merkle.c)
 * ============================================================================ */

pqvf_err_t pqvf_merkle_compute_root(const pqvf_pack_entry_t *entries, uint32_t num_entries,
                                    uint8_t root_out[PQVF_HASH_SIZE]);

pqvf_err_t pqvf_merkle_verify_entry(const pqvf_pack_entry_t *entries, uint32_t num_entries,
                                    uint32_t idx, const uint8_t expected_root[PQVF_HASH_SIZE]);

/* ============================================================================
 * Inline Xattr Tag & Metadata Digest API (src/xattr_tag.c)
 * ============================================================================ */

uint32_t pqvf_get_inode_gen(const char *path);
void pqvf_compute_evm_hash128(const struct stat *st, uint32_t i_gen, uint8_t out[PQVF_META_HASH_SIZE]);
uint64_t pqvf_evm_prefix64(const uint8_t meta_hash[PQVF_META_HASH_SIZE]);
void pqvf_hash_path128(const char *path, uint8_t out[PQVF_META_HASH_SIZE]);
uint32_t pqvf_tag_compute_crc(const pqvf_inline_tag_t *tag);
pqvf_err_t pqvf_tag_write(const char *path, const char *xattr_name, const pqvf_inline_tag_t *tag);
pqvf_err_t pqvf_tag_read(const char *path, const char *xattr_name, pqvf_inline_tag_t *tag_out);
pqvf_err_t pqvf_tag_validate(const pqvf_inline_tag_t *tag);

/* ============================================================================
 * Eviction-Resilient Verification Cache API (src/vcache.c)
 * ============================================================================ */

pqvf_err_t pqvf_vcache_init(pqvf_vcache_t *vc, size_t max_entries);
pqvf_err_t pqvf_vcache_init_ex(pqvf_vcache_t *vc, size_t max_entries, pqvf_evict_policy_t policy);
void pqvf_vcache_destroy(pqvf_vcache_t *vc);
void pqvf_vcache_reset_stats(pqvf_vcache_t *vc);
void pqvf_vcache_clear(pqvf_vcache_t *vc);

bool pqvf_vcache_lookup(pqvf_vcache_t *vc, uint32_t dev, uint64_t ino, uint64_t ver_tag);
void pqvf_vcache_insert(pqvf_vcache_t *vc, uint32_t dev, uint64_t ino, uint64_t ver_tag,
                        uint32_t pack_id, pqvf_algo_t algo, bool pinned);
void pqvf_vcache_invalidate(pqvf_vcache_t *vc, uint32_t dev, uint64_t ino);
void pqvf_vcache_invalidate_pack(pqvf_vcache_t *vc, uint32_t pack_id);
bool pqvf_vcache_is_pack_verified(const pqvf_vcache_t *vc, uint32_t pack_id);
const pqvf_pack_entry_t *pqvf_vcache_get_pack_entry(const pqvf_vcache_t *vc, uint32_t pack_id,
                                                    uint8_t tier, uint32_t entry_idx);
void pqvf_vcache_store_verified_pack(pqvf_vcache_t *vc, uint32_t pack_id, uint8_t tier,
                                     uint8_t algo_id, const pqvf_pack_entry_t *entries,
                                     uint32_t num_entries);
size_t pqvf_vcache_memory_bytes(const pqvf_vcache_t *vc);

/* ============================================================================
 * Sequential Signature Pack & Verifier API (src/sig_pack.c)
 * ============================================================================ */

pqvf_err_t pqvf_pack_create(const char *pack_dir,
                            uint32_t pack_id,
                            pqvf_tier_t tier,
                            bool use_fsverity,
                            const pqvf_keypair_t *kp,
                            const char *const *file_paths,
                            uint32_t num_files,
                            const char *xattr_name,
                            uint64_t *bytes_written_out);

pqvf_err_t pqvf_verify_file(const char *pack_dir,
                            const char *file_path,
                            const char *xattr_name,
                            const pqvf_keypair_t *kp,
                            pqvf_vcache_t *vc,
                            bool batch_prefill_siblings,
                            pqvf_verify_result_t *res_out);

pqvf_err_t pqvf_pack_path(const char *pack_dir, uint32_t pack_id, pqvf_tier_t tier,
                          char *out_buf, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* PQVERIFS_H */
