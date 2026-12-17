#define _GNU_SOURCE
#include "pqverifs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; printf("  [PASS] %s\n", msg); } \
    else      { g_fail++; printf("  [FAIL] %s (line %d)\n", msg, __LINE__); } \
} while (0)

static void write_file_bytes(const char *path, const uint8_t *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    assert(write(fd, buf, len) == (ssize_t)len);
    close(fd);
}

static void test_all_algorithms(void) {
    printf("\n[Test 1] All 8 Signature Algorithms (Keygen, Sign, Verify, Tamper Reject)\n");
    const uint8_t msg[48] = "PQ-VeriFS test payload for FIPS 204/205 verify!";
    uint8_t *sig = malloc(PQVF_MAX_SIG_SIZE);
    assert(sig != NULL);

    for (int a = 0; a < PQVF_ALGO_COUNT; a++) {
        pqvf_algo_t algo = (pqvf_algo_t)a;
        pqvf_keypair_t *kp = NULL;
        pqvf_err_t err = pqvf_keypair_generate(algo, &kp);
        char label[128];
        snprintf(label, sizeof(label), "%s keygen+sign+verify+tamper", pqvf_algo_name(algo));
        if (err != PQVF_OK) {
            CHECK(false, label);
            continue;
        }
        size_t slen = PQVF_MAX_SIG_SIZE;
        err = pqvf_sign(kp, msg, sizeof(msg), sig, &slen);
        bool ok_sign = (err == PQVF_OK && slen > 0);
        bool ok_ver  = (pqvf_verify(kp, msg, sizeof(msg), sig, slen) == PQVF_OK);

        /* Flip 1 bit in signature and verify rejection */
        sig[slen / 2] ^= 0x01u;
        bool ok_rej = (pqvf_verify(kp, msg, sizeof(msg), sig, slen) != PQVF_OK);

        printf("    %-24s sig=%5zu B\n", pqvf_algo_name(algo), slen);
        CHECK(ok_sign && ok_ver && ok_rej, label);
        pqvf_keypair_free(kp);
    }
    free(sig);
}

static void test_inline_xattr_and_pack(void) {
    printf("\n[Test 2] 64-Byte Inline Xattr Pinning (Zero External Blocks) & Pack Amortization\n");
    const char *dir = "/home/bigdatalab/skim/PQ-veriFS/results/_test_tmp";
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s/files %s/packs", dir, dir, dir);
    assert(system(cmd) == 0);

    const int N = 32;
    char *paths[32];
    blkcnt_t blocks_before[32];
    uint8_t payload[2048];
    for (int i = 0; i < N; i++) {
        paths[i] = malloc(256);
        snprintf(paths[i], 256, "%s/files/f_%02d.bin", dir, i);
        memset(payload, (uint8_t)(0x30 + i), sizeof(payload));
        write_file_bytes(paths[i], payload, sizeof(payload));
        struct stat st;
        assert(stat(paths[i], &st) == 0);
        blocks_before[i] = st.st_blocks;
    }

    pqvf_keypair_t *kp = NULL;
    assert(pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &kp) == PQVF_OK);

    char pack_dir[256];
    snprintf(pack_dir, sizeof(pack_dir), "%s/packs", dir);
    uint64_t pack_bytes = 0;
    pqvf_err_t err = pqvf_pack_create(pack_dir, 1, PQVF_TIER_STATIC_PACK, false, kp,
                                      (const char *const *)paths, N, PQVF_XATTR_NAME_USER, &pack_bytes);
    CHECK(err == PQVF_OK, "ML-DSA-87 pack creation succeeds (no ext4 ENOSPC!)");
    CHECK(pack_bytes % PQVF_FLASH_PAGE_SIZE == 0, "Pack file is 4096-byte flash-page aligned");

    int extra_blocks = 0;
    for (int i = 0; i < N; i++) {
        struct stat st;
        assert(stat(paths[i], &st) == 0);
        if (st.st_blocks != blocks_before[i]) extra_blocks++;
    }
    CHECK(extra_blocks == 0, "Zero external xattr blocks allocated across all 32 files (100% inline!)");

    /* Verify all 32 files: PQC signature must be verified EXACTLY ONCE */
    pqvf_vcache_t vc;
    assert(pqvf_vcache_init(&vc, 1024) == PQVF_OK);

    int all_ok = 1;
    for (int i = 0; i < N; i++) {
        pqvf_verify_result_t vr;
        if (pqvf_verify_file(pack_dir, paths[i], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr) != PQVF_OK) {
            all_ok = 0;
        }
    }
    CHECK(all_ok == 1, "All 32 files verified successfully under ML-DSA-87 pack");
    CHECK(vc.stats.pqc_verifies == 1, "Amortization: exactly 1 ML-DSA-87 verify for 32 files");

    /* Second pass: 100% ERVC cache hits, 0 PQC verifies */
    uint64_t hits_before = vc.stats.hits;
    for (int i = 0; i < N; i++) {
        pqvf_verify_result_t vr;
        assert(pqvf_verify_file(pack_dir, paths[i], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr) == PQVF_OK);
        assert(vr.cache_hit);
    }
    CHECK(vc.stats.hits - hits_before == (uint64_t)N, "Second pass achieves 100% ERVC cache hits");
    CHECK(vc.stats.pqc_verifies == 1, "Zero additional PQC verifies on ERVC warm pass");

    /* Security Invariant Tests */
    printf("\n[Test 3] Security Tamper Detection & Invalidation Invariants\n");

    /* T1: Wrong public key */
    pqvf_keypair_t *wrong_kp = NULL;
    assert(pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &wrong_kp) == PQVF_OK);
    pqvf_vcache_clear(&vc);
    pqvf_verify_result_t vr;
    err = pqvf_verify_file(pack_dir, paths[0], PQVF_XATTR_NAME_USER, wrong_kp, &vc, false, &vr);
    CHECK(err == PQVF_ERR_SIG_INVALID, "T1: Rejects verification under wrong ML-DSA-87 public key");
    pqvf_keypair_free(wrong_kp);

    /* T2: Data bit-flip (also tests automatic mtime/write invalidation on warm ERVC!) */
    assert(pqvf_verify_file(pack_dir, paths[1], PQVF_XATTR_NAME_USER, kp, &vc, false, &vr) == PQVF_OK);
    usleep(5000);
    int fd = open(paths[1], O_RDWR);
    assert(fd >= 0);
    uint8_t byte0 = 0;
    assert(read(fd, &byte0, 1) == 1);
    byte0 ^= 0xFFu;
    lseek(fd, 0, SEEK_SET);
    assert(write(fd, &byte0, 1) == 1);
    close(fd);
    err = pqvf_verify_file(pack_dir, paths[1], PQVF_XATTR_NAME_USER, kp, &vc, false, &vr);
    CHECK(err == PQVF_ERR_DIGEST_MISMATCH, "T2: Auto-invalidates ERVC and detects 1-bit file tamper");

    /* T3: Metadata / EVM tampering (chmod) */
    pqvf_vcache_clear(&vc);
    assert(chmod(paths[2], 0755) == 0);
    err = pqvf_verify_file(pack_dir, paths[2], PQVF_XATTR_NAME_USER, kp, &vc, false, &vr);
    CHECK(err == PQVF_ERR_EVM_MISMATCH, "T3: Detects metadata/mode tamper (EVM binding)");

    /* T4: Inline xattr tag tampering */
    pqvf_vcache_clear(&vc);
    pqvf_inline_tag_t bad_tag;
    assert(pqvf_tag_read(paths[3], PQVF_XATTR_NAME_USER, &bad_tag) == PQVF_OK);
    bad_tag.digest[0] ^= 0x01u;
    assert(setxattr(paths[3], PQVF_XATTR_NAME_USER, &bad_tag, sizeof(bad_tag), 0) == 0);
    err = pqvf_verify_file(pack_dir, paths[3], PQVF_XATTR_NAME_USER, kp, &vc, false, &vr);
    CHECK(err == PQVF_ERR_TAG_CORRUPT, "T4: Detects inline xattr tag corruption via CRC32");

    /* T5: Pack signature corruption */
    char ppath[512];
    pqvf_pack_path(pack_dir, 1, PQVF_TIER_STATIC_PACK, ppath, sizeof(ppath));
    int pfd = open(ppath, O_RDWR);
    assert(pfd >= 0);
    lseek(pfd, (off_t)(sizeof(pqvf_pack_header_t) + N * sizeof(pqvf_pack_entry_t) + 100), SEEK_SET);
    uint8_t sb = 0;
    assert(read(pfd, &sb, 1) == 1);
    sb ^= 0x80u;
    lseek(pfd, -1, SEEK_CUR);
    assert(write(pfd, &sb, 1) == 1);
    close(pfd);
    pqvf_vcache_clear(&vc);
    err = pqvf_verify_file(pack_dir, paths[4], PQVF_XATTR_NAME_USER, kp, &vc, false, &vr);
    CHECK(err == PQVF_ERR_SIG_INVALID, "T5: Detects PQC signature corruption inside pack file");

    /* T6: Dynamic append-only log + fs-verity 4KB page Merkle root */
    char bigpath[256];
    snprintf(bigpath, sizeof(bigpath), "%s/files/model_chunk.bin", dir);
    uint8_t *bigbuf = malloc(131072);
    for (size_t i = 0; i < 131072; i++) bigbuf[i] = (uint8_t)(i * 31 + 7);
    write_file_bytes(bigpath, bigbuf, 131072);
    free(bigbuf);

    const char *dyn_list[1] = { bigpath };
    err = pqvf_pack_create(pack_dir, 100, PQVF_TIER_DYNAMIC_LOG, true, kp, dyn_list, 1, PQVF_XATTR_NAME_USER, NULL);
    CHECK(err == PQVF_OK, "T6a: Dynamic log slot + fs-verity 4KB Merkle root created");
    pqvf_vcache_clear(&vc);
    err = pqvf_verify_file(pack_dir, bigpath, PQVF_XATTR_NAME_USER, kp, &vc, false, &vr);
    CHECK(err == PQVF_OK, "T6b: Dynamic fs-verity file verified cleanly");

    /* T6c: Cross-file rename / path-swap detection via full 256-bit path_hash[32] */
    char moved_path[280];
    snprintf(moved_path, sizeof(moved_path), "%s/files/model_chunk_renamed.bin", dir);
    assert(rename(bigpath, moved_path) == 0);
    pqvf_vcache_clear(&vc);
    err = pqvf_verify_file(pack_dir, moved_path, PQVF_XATTR_NAME_USER, kp, &vc, false, &vr);
    CHECK(err == PQVF_ERR_MERKLE_MISMATCH, "T6c: Detects file rename/path-swap via 256-bit leaf path_hash");
    assert(rename(moved_path, bigpath) == 0);

    /* T7: Oversubscribed ERVC policy comparison (eBWS vs Pure LRU under cold scan pollution) */
    pqvf_vcache_t vc_ebws, vc_lru;
    assert(pqvf_vcache_init_ex(&vc_ebws, 64, PQVF_EVICT_EBWS) == PQVF_OK);
    assert(pqvf_vcache_init_ex(&vc_lru,  64, PQVF_EVICT_LRU)  == PQVF_OK);
    /* Warm 32 hot files (20 opens each) */
    for (int r = 0; r < 20; r++) {
        for (uint64_t h = 1; h <= 32; h++) {
            if (!pqvf_vcache_lookup(&vc_ebws, 1, h, 100)) pqvf_vcache_insert(&vc_ebws, 1, h, 100, 1, PQVF_ALGO_ML_DSA_87, true);
            if (!pqvf_vcache_lookup(&vc_lru,  1, h, 100)) pqvf_vcache_insert(&vc_lru,  1, h, 100, 1, PQVF_ALGO_ML_DSA_87, true);
        }
    }
    /* Inject 256 cold 1-shot scan files (pollutes LRU!) */
    for (uint64_t c = 1000; c < 1256; c++) {
        pqvf_vcache_insert(&vc_ebws, 1, c, 100, 99, PQVF_ALGO_ML_DSA_87, false);
        pqvf_vcache_insert(&vc_lru,  1, c, 100, 99, PQVF_ALGO_ML_DSA_87, false);
    }
    int ebws_retained = 0, lru_retained = 0;
    for (uint64_t h = 1; h <= 32; h++) {
        if (pqvf_vcache_lookup(&vc_ebws, 1, h, 100)) ebws_retained++;
        if (pqvf_vcache_lookup(&vc_lru,  1, h, 100)) lru_retained++;
    }
    printf("    Oversubscribed hot-set retention after 256-file cold scan: eBWS=%d/32 vs LRU=%d/32\n",
           ebws_retained, lru_retained);
    CHECK(ebws_retained > lru_retained, "T7: eBWS frequency pinning resists cold-scan thrashing vs Pure LRU");
    pqvf_vcache_destroy(&vc_ebws);
    pqvf_vcache_destroy(&vc_lru);

    pqvf_vcache_destroy(&vc);
    pqvf_keypair_free(kp);
    for (int i = 0; i < N; i++) free(paths[i]);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    assert(system(cmd) == 0);
}

int main(void) {
    printf("=== PQ-VeriFS Correctness & Security Invariant Test Suite ===\n");
    test_all_algorithms();
    test_inline_xattr_and_pack();
    printf("\nSummary: %d passed, %d failed.\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
