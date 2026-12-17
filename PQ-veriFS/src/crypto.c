#define _GNU_SOURCE
#include "pqverifs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>

struct pqvf_keypair {
    pqvf_algo_t algo;
    EVP_PKEY *pkey;      /* Primary key (or ECDSA in Hybrid mode) */
    EVP_PKEY *pkey_pqc;  /* Secondary ML-DSA-65 key in Hybrid mode */
};

static const char *ALGO_NAMES[PQVF_ALGO_COUNT] = {
    "ECDSA-P256",
    "RSA-2048",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "Hybrid-ECDSA+ML-DSA-65"
};

const char *pqvf_algo_name(pqvf_algo_t algo) {
    if ((int)algo < 0 || algo >= PQVF_ALGO_COUNT) return "UNKNOWN";
    return ALGO_NAMES[algo];
}

int pqvf_algo_from_name(const char *name, pqvf_algo_t *out) {
    if (!name || !out) return -1;
    for (int i = 0; i < PQVF_ALGO_COUNT; i++) {
        if (strcasecmp(name, ALGO_NAMES[i]) == 0) {
            *out = (pqvf_algo_t)i;
            return 0;
        }
    }
    return -1;
}

uint64_t pqvf_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Standard IEEE 802.3 CRC32 */
static uint32_t crc32_table[256];
static bool crc32_inited = false;

static void crc32_init_table(void) {
    if (crc32_inited) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++) {
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        crc32_table[i] = c;
    }
    crc32_inited = true;
}

uint32_t pqvf_crc32(const void *data, size_t len) {
    crc32_init_table();
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c = crc32_table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

static EVP_PKEY *gen_single_key(pqvf_algo_t algo) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    switch (algo) {
    case PQVF_ALGO_ECDSA_P256:
        pkey = EVP_EC_gen("P-256");
        break;
    case PQVF_ALGO_RSA_2048:
        pkey = EVP_RSA_gen(2048);
        break;
    case PQVF_ALGO_ML_DSA_44:
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL);
        if (ctx && EVP_PKEY_keygen_init(ctx) == 1)
            EVP_PKEY_generate(ctx, &pkey);
        EVP_PKEY_CTX_free(ctx);
        break;
    case PQVF_ALGO_ML_DSA_65:
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
        if (ctx && EVP_PKEY_keygen_init(ctx) == 1)
            EVP_PKEY_generate(ctx, &pkey);
        EVP_PKEY_CTX_free(ctx);
        break;
    case PQVF_ALGO_ML_DSA_87:
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);
        if (ctx && EVP_PKEY_keygen_init(ctx) == 1)
            EVP_PKEY_generate(ctx, &pkey);
        EVP_PKEY_CTX_free(ctx);
        break;
    case PQVF_ALGO_SLH_DSA_128S:
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "SLH-DSA-SHA2-128s", NULL);
        if (ctx && EVP_PKEY_keygen_init(ctx) == 1)
            EVP_PKEY_generate(ctx, &pkey);
        EVP_PKEY_CTX_free(ctx);
        break;
    case PQVF_ALGO_SLH_DSA_128F:
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "SLH-DSA-SHA2-128f", NULL);
        if (ctx && EVP_PKEY_keygen_init(ctx) == 1)
            EVP_PKEY_generate(ctx, &pkey);
        EVP_PKEY_CTX_free(ctx);
        break;
    default:
        break;
    }
    return pkey;
}

pqvf_err_t pqvf_keypair_generate(pqvf_algo_t algo, pqvf_keypair_t **out) {
    if (!out || algo >= PQVF_ALGO_COUNT) return PQVF_ERR_INVALID_ARG;
    pqvf_keypair_t *kp = calloc(1, sizeof(*kp));
    if (!kp) return PQVF_ERR_NO_MEM;
    kp->algo = algo;

    if (algo == PQVF_ALGO_HYBRID_ECDSA_MLDSA65) {
        kp->pkey = gen_single_key(PQVF_ALGO_ECDSA_P256);
        kp->pkey_pqc = gen_single_key(PQVF_ALGO_ML_DSA_65);
        if (!kp->pkey || !kp->pkey_pqc) {
            pqvf_keypair_free(kp);
            return PQVF_ERR_CRYPTO;
        }
    } else {
        kp->pkey = gen_single_key(algo);
        if (!kp->pkey) {
            pqvf_keypair_free(kp);
            return PQVF_ERR_CRYPTO;
        }
    }
    *out = kp;
    return PQVF_OK;
}

void pqvf_keypair_free(pqvf_keypair_t *kp) {
    if (!kp) return;
    if (kp->pkey) EVP_PKEY_free(kp->pkey);
    if (kp->pkey_pqc) EVP_PKEY_free(kp->pkey_pqc);
    free(kp);
}

pqvf_algo_t pqvf_keypair_algo(const pqvf_keypair_t *kp) {
    return kp ? kp->algo : PQVF_ALGO_COUNT;
}

static bool is_pqc_oneshot(pqvf_algo_t algo) {
    return (algo == PQVF_ALGO_ML_DSA_44 ||
            algo == PQVF_ALGO_ML_DSA_65 ||
            algo == PQVF_ALGO_ML_DSA_87 ||
            algo == PQVF_ALGO_SLH_DSA_128S ||
            algo == PQVF_ALGO_SLH_DSA_128F);
}

static pqvf_err_t sign_single(EVP_PKEY *pkey, bool oneshot,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t *sig_out, size_t *sig_len_io) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) return PQVF_ERR_NO_MEM;

    int ok = 0;
    const char *mdname = oneshot ? NULL : "SHA256";
    if (EVP_DigestSignInit_ex(mctx, NULL, mdname, NULL, NULL, pkey, NULL) == 1) {
        size_t req = 0;
        if (EVP_DigestSign(mctx, NULL, &req, msg, msg_len) == 1) {
            if (*sig_len_io < req) {
                EVP_MD_CTX_free(mctx);
                return PQVF_ERR_INVALID_ARG;
            }
            size_t actual = *sig_len_io;
            if (EVP_DigestSign(mctx, sig_out, &actual, msg, msg_len) == 1) {
                *sig_len_io = actual;
                ok = 1;
            }
        }
    }
    EVP_MD_CTX_free(mctx);
    return ok ? PQVF_OK : PQVF_ERR_CRYPTO;
}

static pqvf_err_t verify_single(EVP_PKEY *pkey, bool oneshot,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len) {
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) return PQVF_ERR_NO_MEM;

    int ok = 0;
    const char *mdname = oneshot ? NULL : "SHA256";
    if (EVP_DigestVerifyInit_ex(mctx, NULL, mdname, NULL, NULL, pkey, NULL) == 1) {
        if (EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len) == 1) {
            ok = 1;
        }
    }
    EVP_MD_CTX_free(mctx);
    return ok ? PQVF_OK : PQVF_ERR_SIG_INVALID;
}

pqvf_err_t pqvf_sign(const pqvf_keypair_t *kp,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t *sig_out, size_t *sig_len_io) {
    if (!kp || !msg || !sig_out || !sig_len_io) return PQVF_ERR_INVALID_ARG;

    if (kp->algo == PQVF_ALGO_HYBRID_ECDSA_MLDSA65) {
        /* Wire format: [2B len_ecdsa][ecdsa_sig][mldsa65_sig] */
        if (*sig_len_io < 4096) return PQVF_ERR_INVALID_ARG;
        size_t ec_len = 256;
        uint8_t ec_buf[256];
        pqvf_err_t err = sign_single(kp->pkey, false, msg, msg_len, ec_buf, &ec_len);
        if (err != PQVF_OK) return err;

        size_t pqc_cap = *sig_len_io - 2 - ec_len;
        size_t pqc_len = pqc_cap;
        err = sign_single(kp->pkey_pqc, true, msg, msg_len, sig_out + 2 + ec_len, &pqc_len);
        if (err != PQVF_OK) return err;

        sig_out[0] = (uint8_t)(ec_len & 0xFFu);
        sig_out[1] = (uint8_t)((ec_len >> 8) & 0xFFu);
        memcpy(sig_out + 2, ec_buf, ec_len);
        *sig_len_io = 2 + ec_len + pqc_len;
        return PQVF_OK;
    }

    return sign_single(kp->pkey, is_pqc_oneshot(kp->algo), msg, msg_len, sig_out, sig_len_io);
}

pqvf_err_t pqvf_verify(const pqvf_keypair_t *kp,
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len) {
    if (!kp || !msg || !sig || sig_len == 0) return PQVF_ERR_INVALID_ARG;

    if (kp->algo == PQVF_ALGO_HYBRID_ECDSA_MLDSA65) {
        if (sig_len < 4) return PQVF_ERR_SIG_INVALID;
        size_t ec_len = (size_t)sig[0] | ((size_t)sig[1] << 8);
        if (2 + ec_len >= sig_len) return PQVF_ERR_SIG_INVALID;
        pqvf_err_t e1 = verify_single(kp->pkey, false, msg, msg_len, sig + 2, ec_len);
        if (e1 != PQVF_OK) return e1;
        return verify_single(kp->pkey_pqc, true, msg, msg_len,
                             sig + 2 + ec_len, sig_len - 2 - ec_len);
    }

    return verify_single(kp->pkey, is_pqc_oneshot(kp->algo), msg, msg_len, sig, sig_len);
}

pqvf_err_t pqvf_keypair_sizes(const pqvf_keypair_t *kp, size_t *pub_len, size_t *priv_len, size_t *sig_max_len) {
    if (!kp) return PQVF_ERR_INVALID_ARG;
    size_t pu = 0, pr = 0;

    if (kp->algo == PQVF_ALGO_HYBRID_ECDSA_MLDSA65) {
        size_t pu1 = 0, pr1 = 0, pu2 = 0, pr2 = 0;
        int d1 = i2d_PUBKEY(kp->pkey, NULL);
        int d2 = i2d_PUBKEY(kp->pkey_pqc, NULL);
        if (d1 > 0) pu1 = (size_t)d1;
        if (d2 > 0) pu2 = (size_t)d2;
        int p1 = i2d_PrivateKey(kp->pkey, NULL);
        int p2 = i2d_PrivateKey(kp->pkey_pqc, NULL);
        if (p1 > 0) pr1 = (size_t)p1;
        if (p2 > 0) pr2 = (size_t)p2;
        pu = pu1 + pu2;
        pr = pr1 + pr2;
    } else {
        int d = i2d_PUBKEY(kp->pkey, NULL);
        int p = i2d_PrivateKey(kp->pkey, NULL);
        if (d > 0) pu = (size_t)d;
        if (p > 0) pr = (size_t)p;
    }

    if (pub_len) *pub_len = pu;
    if (priv_len) *priv_len = pr;
    if (sig_max_len) {
        uint8_t dummy[32] = {0};
        uint8_t *tmp = malloc(PQVF_MAX_SIG_SIZE);
        size_t slen = PQVF_MAX_SIG_SIZE;
        if (tmp && pqvf_sign(kp, dummy, sizeof(dummy), tmp, &slen) == PQVF_OK) {
            *sig_max_len = slen;
        } else {
            *sig_max_len = 0;
        }
        free(tmp);
    }
    return PQVF_OK;
}

pqvf_err_t pqvf_sha256_buf(const uint8_t *data, size_t len, uint8_t out[PQVF_HASH_SIZE]) {
    unsigned int olen = 0;
    if (EVP_Digest(data, len, out, &olen, EVP_sha256(), NULL) != 1 || olen != PQVF_HASH_SIZE)
        return PQVF_ERR_CRYPTO;
    return PQVF_OK;
}

pqvf_err_t pqvf_sha3_256_buf(const uint8_t *data, size_t len, uint8_t out[PQVF_HASH_SIZE]) {
    unsigned int olen = 0;
    if (EVP_Digest(data, len, out, &olen, EVP_sha3_256(), NULL) != 1 || olen != PQVF_HASH_SIZE)
        return PQVF_ERR_CRYPTO;
    return PQVF_OK;
}

pqvf_err_t pqvf_sha256_file(const char *path, uint8_t out[PQVF_HASH_SIZE], uint64_t *bytes_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return PQVF_ERR_IO;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { close(fd); return PQVF_ERR_NO_MEM; }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx); close(fd); return PQVF_ERR_CRYPTO;
    }

    uint8_t buf[65536];
    uint64_t total = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (EVP_DigestUpdate(ctx, buf, (size_t)n) != 1) {
            EVP_MD_CTX_free(ctx); close(fd); return PQVF_ERR_CRYPTO;
        }
        total += (uint64_t)n;
    }
    close(fd);
    if (n < 0) { EVP_MD_CTX_free(ctx); return PQVF_ERR_IO; }

    unsigned int olen = 0;
    int ok = EVP_DigestFinal_ex(ctx, out, &olen);
    EVP_MD_CTX_free(ctx);
    if (ok != 1 || olen != PQVF_HASH_SIZE) return PQVF_ERR_CRYPTO;
    if (bytes_out) *bytes_out = total;
    return PQVF_OK;
}

/*
 * fs-verity-style 4 KB block Merkle tree root computation using Cortex-A76 HW SHA-256.
 * Each 4 KB data block (zero-padded if partial) hashes to a 32 B digest; 128 digests
 * form one 4 KB hash block; levels fold upwards until a single 32 B root remains.
 */
pqvf_err_t pqvf_fsverity_root_file(const char *path, uint8_t root_out[PQVF_HASH_SIZE], uint64_t *bytes_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return PQVF_ERR_IO;

    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return PQVF_ERR_IO; }
    uint64_t fsize = (uint64_t)st.st_size;
    if (bytes_out) *bytes_out = fsize;

    if (fsize == 0) {
        close(fd);
        return pqvf_sha256_buf((const uint8_t *)"", 0, root_out);
    }

    uint64_t nblocks = (fsize + PQVF_FLASH_PAGE_SIZE - 1) / PQVF_FLASH_PAGE_SIZE;
    uint8_t *level = malloc(nblocks * PQVF_HASH_SIZE);
    if (!level) { close(fd); return PQVF_ERR_NO_MEM; }

    uint8_t page[PQVF_FLASH_PAGE_SIZE];
    for (uint64_t b = 0; b < nblocks; b++) {
        memset(page, 0, sizeof(page));
        size_t got = 0;
        while (got < PQVF_FLASH_PAGE_SIZE) {
            ssize_t r = read(fd, page + got, PQVF_FLASH_PAGE_SIZE - got);
            if (r < 0) { free(level); close(fd); return PQVF_ERR_IO; }
            if (r == 0) break;
            got += (size_t)r;
        }
        if (pqvf_sha256_buf(page, PQVF_FLASH_PAGE_SIZE, level + b * PQVF_HASH_SIZE) != PQVF_OK) {
            free(level); close(fd); return PQVF_ERR_CRYPTO;
        }
    }
    close(fd);

    /* Fold 128 hashes (4096 B) per parent node like Linux fs-verity */
    uint64_t cur = nblocks;
    while (cur > 1) {
        uint64_t next_n = (cur + 127) / 128;
        uint8_t *next = malloc(next_n * PQVF_HASH_SIZE);
        if (!next) { free(level); return PQVF_ERR_NO_MEM; }

        for (uint64_t p = 0; p < next_n; p++) {
            memset(page, 0, sizeof(page));
            uint64_t start = p * 128;
            uint64_t cnt = (cur - start < 128) ? (cur - start) : 128;
            memcpy(page, level + start * PQVF_HASH_SIZE, cnt * PQVF_HASH_SIZE);
            if (pqvf_sha256_buf(page, PQVF_FLASH_PAGE_SIZE, next + p * PQVF_HASH_SIZE) != PQVF_OK) {
                free(next); free(level); return PQVF_ERR_CRYPTO;
            }
        }
        free(level);
        level = next;
        cur = next_n;
    }

    memcpy(root_out, level, PQVF_HASH_SIZE);
    free(level);
    return PQVF_OK;
}

pqvf_err_t pqvf_fsverity_verify_page(const char *path, uint64_t page_idx,
                                     const uint8_t expected_root[PQVF_HASH_SIZE]) {
    (void)page_idx;
    uint8_t actual[PQVF_HASH_SIZE];
    pqvf_err_t err = pqvf_fsverity_root_file(path, actual, NULL);
    if (err != PQVF_OK) return err;
    return (memcmp(actual, expected_root, PQVF_HASH_SIZE) == 0) ? PQVF_OK : PQVF_ERR_DIGEST_MISMATCH;
}
