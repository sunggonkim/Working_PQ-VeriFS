#define _GNU_SOURCE
#include "pqverifs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/xattr.h>

#define RES_DIR  "/home/bigdatalab/skim/PQ-veriFS/results"
#define WORK_DIR "/home/bigdatalab/skim/PQ-veriFS/results/_bench_work"

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static double percentile(double *sorted, size_t n, double p) {
    if (n == 0) return 0.0;
    double idx = (p / 100.0) * (double)(n - 1);
    size_t lo = (size_t)floor(idx);
    size_t hi = (size_t)ceil(idx);
    if (hi >= n) hi = n - 1;
    double frac = idx - (double)lo;
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

static double mean_arr(const double *arr, size_t n) {
    double s = 0.0;
    for (size_t i = 0; i < n; i++) s += arr[i];
    return n ? s / (double)n : 0.0;
}

static double read_temp_c(void) {
    FILE *f = fopen("/sys/class/thermal/thermal_zone0/temp", "r");
    if (!f) return -1.0;
    long v = 0;
    if (fscanf(f, "%ld", &v) != 1) v = -1000;
    fclose(f);
    return (double)v / 1000.0;
}

typedef struct {
    unsigned long long user, nice, sys, idle, iowait, irq, softirq, steal;
} cpu_sample_t;

static void read_cpu_stat(cpu_sample_t *s) {
    memset(s, 0, sizeof(*s));
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return;
    if (fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
               &s->user, &s->nice, &s->sys, &s->idle,
               &s->iowait, &s->irq, &s->softirq, &s->steal) < 4) {
        memset(s, 0, sizeof(*s));
    }
    fclose(f);
}

static double cpu_util_pct(const cpu_sample_t *a, const cpu_sample_t *b) {
    unsigned long long idle_a = a->idle + a->iowait;
    unsigned long long idle_b = b->idle + b->iowait;
    unsigned long long tot_a = a->user + a->nice + a->sys + idle_a + a->irq + a->softirq + a->steal;
    unsigned long long tot_b = b->user + b->nice + b->sys + idle_b + b->irq + b->softirq + b->steal;
    unsigned long long dt = tot_b - tot_a;
    unsigned long long di = idle_b - idle_a;
    if (dt == 0) return 0.0;
    return 100.0 * (double)(dt - di) / (double)dt;
}

static void create_corpus(const char *dir, int nfiles, char **paths_out) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s/files %s/packs %s/sidecar", dir, dir, dir, dir);
    if (system(cmd) != 0) exit(1);

    /* Realistic edge file size mix: 50% 4KB, 30% 16KB, 15% 32KB, 5% 64KB */
    static const size_t sizes[20] = {
        4096, 4096, 4096, 4096, 4096, 4096, 4096, 4096, 4096, 4096,
        16384, 16384, 16384, 16384, 16384, 16384,
        32768, 32768, 32768,
        65536
    };
    uint8_t *buf = malloc(65536);
    for (size_t k = 0; k < 65536; k++) buf[k] = (uint8_t)((k * 131 + 17) & 0xFFu);

    for (int i = 0; i < nfiles; i++) {
        paths_out[i] = malloc(256);
        snprintf(paths_out[i], 256, "%s/files/edge_%04d.dat", dir, i);
        size_t sz = sizes[i % 20];
        buf[0] = (uint8_t)(i & 0xFFu);
        buf[1] = (uint8_t)((i >> 8) & 0xFFu);
        int fd = open(paths_out[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) exit(1);
        if (write(fd, buf, sz) != (ssize_t)sz) exit(1);
        close(fd);
    }
    free(buf);
}

static void free_corpus(char **paths, int nfiles) {
    for (int i = 0; i < nfiles; i++) free(paths[i]);
}

/* ============================================================================
 * EXP 1: Hardware Crypto Asymmetry on Raspberry Pi 5 (Cortex-A76)
 * ============================================================================ */
static void run_exp1_crypto_asymmetry(void) {
    printf("\n[Exp 1] Hardware Crypto Asymmetry (Cortex-A76 HW SHA-2 vs SW SHA-3/SHAKE & PQC Signatures)\n");
    FILE *jf = fopen(RES_DIR "/exp1_crypto_asymmetry.json", "w");
    fprintf(jf, "{\n");

    /* 1A: SHA-256 (HW sha2) vs SHA3-256 (SW, no sha3 instruction on RPi 5) */
    size_t buf_sizes[3] = { 4096, 65536, 1048576 };
    const char *buf_labels[3] = { "4KB", "64KB", "1MB" };
    fprintf(jf, "  \"hash_throughput\": [\n");
    for (int b = 0; b < 3; b++) {
        size_t sz = buf_sizes[b];
        uint8_t *buf = malloc(sz);
        memset(buf, 0x5A, sz);
        uint8_t out[32];
        int iters = (sz == 4096) ? 10000 : (sz == 65536 ? 1500 : 120);

        uint64_t t0 = pqvf_now_ns();
        for (int i = 0; i < iters; i++) pqvf_sha256_buf(buf, sz, out);
        uint64_t t1 = pqvf_now_ns();
        double sha2_mbps = ((double)sz * (double)iters / (1024.0 * 1024.0)) / ((double)(t1 - t0) / 1e9);

        t0 = pqvf_now_ns();
        for (int i = 0; i < iters; i++) pqvf_sha3_256_buf(buf, sz, out);
        t1 = pqvf_now_ns();
        double sha3_mbps = ((double)sz * (double)iters / (1024.0 * 1024.0)) / ((double)(t1 - t0) / 1e9);

        printf("  Hash %-4s: SHA-256(HW)=%7.1f MB/s | SHA3-256(SW)=%6.1f MB/s | Ratio=%.2fx\n",
               buf_labels[b], sha2_mbps, sha3_mbps, sha2_mbps / sha3_mbps);
        fprintf(jf, "    {\"size\":\"%s\",\"bytes\":%zu,\"sha256_mbps\":%.2f,\"sha3_256_mbps\":%.2f,\"ratio\":%.2f}%s\n",
                buf_labels[b], sz, sha2_mbps, sha3_mbps, sha2_mbps / sha3_mbps, (b < 2) ? "," : "");
        free(buf);
    }
    fprintf(jf, "  ],\n");

    /* 1B: Signature algorithms */
    const uint8_t msg[48] = "PQ-VeriFS Merkle root benchmark message payload";
    uint8_t *sig = malloc(PQVF_MAX_SIG_SIZE);
    fprintf(jf, "  \"signatures\": [\n");
    for (int a = 0; a < PQVF_ALGO_COUNT; a++) {
        pqvf_algo_t algo = (pqvf_algo_t)a;
        int kg_iters  = (algo == PQVF_ALGO_RSA_2048 || algo == PQVF_ALGO_SLH_DSA_128S) ? 5 : 20;
        int sg_iters  = (algo == PQVF_ALGO_SLH_DSA_128S) ? 5 :
                        (algo == PQVF_ALGO_SLH_DSA_128F ? 15 :
                        (algo == PQVF_ALGO_RSA_2048 ? 30 : 150));
        int vf_iters  = (algo == PQVF_ALGO_SLH_DSA_128F) ? 100 : 300;

        pqvf_keypair_t *kp = NULL;
        uint64_t t0 = pqvf_now_ns();
        for (int i = 0; i < kg_iters; i++) {
            pqvf_keypair_free(kp);
            pqvf_keypair_generate(algo, &kp);
        }
        uint64_t t1 = pqvf_now_ns();
        double kg_ms = (double)(t1 - t0) / 1e6 / (double)kg_iters;

        size_t pub_len = 0, priv_len = 0, sig_len = 0;
        pqvf_keypair_sizes(kp, &pub_len, &priv_len, &sig_len);

        size_t actual_slen = PQVF_MAX_SIG_SIZE;
        t0 = pqvf_now_ns();
        for (int i = 0; i < sg_iters; i++) {
            actual_slen = PQVF_MAX_SIG_SIZE;
            pqvf_sign(kp, msg, sizeof(msg), sig, &actual_slen);
        }
        t1 = pqvf_now_ns();
        double sign_us = (double)(t1 - t0) / 1e3 / (double)sg_iters;

        t0 = pqvf_now_ns();
        for (int i = 0; i < vf_iters; i++) {
            pqvf_verify(kp, msg, sizeof(msg), sig, actual_slen);
        }
        t1 = pqvf_now_ns();
        double ver_us = (double)(t1 - t0) / 1e3 / (double)vf_iters;

        printf("  %-24s sig=%5zuB pub=%4zuB | kg=%6.2fms sign=%8.1fus verify=%7.1fus\n",
               pqvf_algo_name(algo), actual_slen, pub_len, kg_ms, sign_us, ver_us);
        fprintf(jf, "    {\"algo\":\"%s\",\"sig_bytes\":%zu,\"pub_bytes\":%zu,\"keygen_ms\":%.3f,\"sign_us\":%.2f,\"verify_us\":%.2f}%s\n",
                pqvf_algo_name(algo), actual_slen, pub_len, kg_ms, sign_us, ver_us,
                (a + 1 < PQVF_ALGO_COUNT) ? "," : "");
        pqvf_keypair_free(kp);
    }
    fprintf(jf, "  ]\n}\n");
    fclose(jf);
    free(sig);
}

/* ============================================================================
 * EXP 2: Filesystem xattr Structural Mismatch & Real Storage Overhead
 * ============================================================================ */
static void run_exp2_xattr_storage(void) {
    printf("\n[Exp 2] Real ext4 xattr Structural Mismatch & 1,024-File Storage Overhead\n");
    FILE *jf = fopen(RES_DIR "/exp2_xattr_storage.json", "w");
    fprintf(jf, "{\n");

    /* 2A: Exact ext4 xattr boundary probe */
    const char *probe = WORK_DIR "_probe.bin";
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (write(fd, "x", 1) != 1) exit(1);
    close(fd);
    struct stat st0;
    stat(probe, &st0);
    blkcnt_t base_blk = st0.st_blocks;

    typedef struct { const char *name; size_t bytes; } probe_case_t;
    static const probe_case_t cases[] = {
        {"PQ-VeriFS Tag",            64},
        {"ECDSA-P256 (IMA)",         72},
        {"ECDSA-P256 (IMA+EVM)",    144},
        {"RSA-2048 (IMA)",          256},
        {"ML-DSA-44 (IMA)",        2420},
        {"ML-DSA-65 (IMA)",        3309},
        {"Hybrid ECDSA+ML-DSA-65", 3383},
        {"ML-DSA-87 (CNSA 2.0)",   4627},
        {"ML-DSA-44 (IMA+EVM)",    4840},
        {"ML-DSA-65 (IMA+EVM)",    6618},
        {"SLH-DSA-128s (IMA)",     7856},
        {"SLH-DSA-128f (IMA)",    17088}
    };
    int ncases = (int)(sizeof(cases) / sizeof(cases[0]));
    uint8_t *zbuf = calloc(1, 20000);
    memset(zbuf, 0xAB, 20000);

    fprintf(jf, "  \"xattr_probe\": [\n");
    for (int i = 0; i < ncases; i++) {
        removexattr(probe, "user.probe");
        int rc = setxattr(probe, "user.probe", zbuf, cases[i].bytes, 0);
        int err_no = (rc == 0) ? 0 : errno;
        struct stat st;
        stat(probe, &st);
        long extra_bytes = (rc == 0) ? (long)(st.st_blocks - base_blk) * 512L : -1L;
        const char *outcome = (rc != 0) ? "ENOSPC_FAIL" : (extra_bytes == 0 ? "INLINE_OK" : "EXT_4KB_SPILL");
        printf("  %-24s (%5zu B): %-14s extra_disk=%ld B\n", cases[i].name, cases[i].bytes, outcome, extra_bytes);
        fprintf(jf, "    {\"label\":\"%s\",\"sig_bytes\":%zu,\"status\":\"%s\",\"errno\":%d,\"extra_disk_bytes\":%ld}%s\n",
                cases[i].name, cases[i].bytes, outcome, err_no, extra_bytes, (i + 1 < ncases) ? "," : "");
    }
    fprintf(jf, "  ],\n");
    unlink(probe);
    free(zbuf);

    /* 2B: Real 1,024-file edge corpus storage comparison */
    const int N = 1024;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(WORK_DIR, N, paths);

    uint64_t vanilla_disk = 0, logical_data = 0;
    for (int i = 0; i < N; i++) {
        struct stat st;
        stat(paths[i], &st);
        vanilla_disk += (uint64_t)st.st_blocks * 512ULL;
        logical_data += (uint64_t)st.st_size;
    }

    pqvf_algo_t eval_algos[4] = {
        PQVF_ALGO_ML_DSA_44,
        PQVF_ALGO_ML_DSA_65,
        PQVF_ALGO_ML_DSA_87,
        PQVF_ALGO_SLH_DSA_128S
    };
    fprintf(jf, "  \"corpus_nfiles\": %d,\n", N);
    fprintf(jf, "  \"corpus_vanilla_disk_bytes\": %llu,\n", (unsigned long long)vanilla_disk);
    fprintf(jf, "  \"corpus_logical_bytes\": %llu,\n", (unsigned long long)logical_data);
    fprintf(jf, "  \"corpus_storage\": [\n");

    for (int ai = 0; ai < 4; ai++) {
        pqvf_algo_t algo = eval_algos[ai];
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(algo, &kp);
        size_t sig_sz = 0;
        pqvf_keypair_sizes(kp, NULL, NULL, &sig_sz);

        /* Measure PQC-IMA direct xattr on default ext4 */
        uint64_t ima_extra_disk = 0;
        int ima_enospc = 0;
        uint8_t *dummy_sig = calloc(1, sig_sz + 64);
        memset(dummy_sig, 0xCC, sig_sz);
        for (int i = 0; i < N; i++) {
            struct stat s0, s1;
            stat(paths[i], &s0);
            if (setxattr(paths[i], "user.pqc_ima", dummy_sig, sig_sz, 0) == 0) {
                stat(paths[i], &s1);
                ima_extra_disk += (uint64_t)(s1.st_blocks - s0.st_blocks) * 512ULL;
                removexattr(paths[i], "user.pqc_ima");
            } else {
                ima_enospc++;
            }
        }
        free(dummy_sig);

        /* PQC-IMA with ea_inode enabled: per-file external xattr block (4KB) + hidden ea_inode
           (256B inode + ceil(sig_sz/4096)*4096 data blocks per file since signatures are high-entropy) */
        uint64_t ea_blocks_per_file = (sig_sz <= 3800) ? 4096ULL : (4096ULL + ((sig_sz + 4095ULL) / 4096ULL) * 4096ULL);
        uint64_t ima_ea_extra_disk = (uint64_t)N * ea_blocks_per_file;
        uint64_t ima_ea_hidden_inodes = (sig_sz <= 3800) ? 0ULL : (uint64_t)N;

        /* Measure PQ-VeriFS actual disk usage for B=32 and B=64 */
        uint64_t pqvf_b32_extra = 0, pqvf_b64_extra = 0;
        char pdir[256];
        snprintf(pdir, sizeof(pdir), "%s/packs", WORK_DIR);

        /* B = 32 */
        for (int p = 0; p < N / 32; p++) {
            uint64_t wb = 0;
            pqvf_pack_create(pdir, (uint32_t)(1000 + ai * 100 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths[p * 32], 32, PQVF_XATTR_NAME_USER, &wb);
            pqvf_b32_extra += wb;
        }
        /* Verify 0 extra blocks on files themselves */
        uint64_t file_disk_after = 0;
        for (int i = 0; i < N; i++) {
            struct stat st;
            stat(paths[i], &st);
            file_disk_after += (uint64_t)st.st_blocks * 512ULL;
        }
        pqvf_b32_extra += (file_disk_after - vanilla_disk);

        /* B = 64 */
        for (int p = 0; p < N / 64; p++) {
            uint64_t wb = 0;
            pqvf_pack_create(pdir, (uint32_t)(2000 + ai * 100 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths[p * 64], 64, PQVF_XATTR_NAME_USER, &wb);
            pqvf_b64_extra += wb;
        }

        printf("  %-20s | IMA(ext4): fail=%4d extra=%6.1fKB | IMA(ea_inode): extra=%6.1fKB (+%llu inodes) | PQ-VeriFS(B=32): %5.1fKB | PQ-VeriFS(B=64): %5.1fKB\n",
               pqvf_algo_name(algo), ima_enospc, (double)ima_extra_disk / 1024.0,
               (double)ima_ea_extra_disk / 1024.0, (unsigned long long)ima_ea_hidden_inodes,
               (double)pqvf_b32_extra / 1024.0, (double)pqvf_b64_extra / 1024.0);

        fprintf(jf, "    {\"algo\":\"%s\",\"sig_bytes\":%zu,\"ima_enospc_count\":%d,\"ima_default_extra_kb\":%.2f,"
                    "\"ima_ea_inode_extra_kb\":%.2f,\"ima_ea_hidden_inodes\":%llu,"
                    "\"pqvf_b32_extra_kb\":%.2f,\"pqvf_b64_extra_kb\":%.2f,\"reduction_vs_ea_b64\":%.2f}%s\n",
                pqvf_algo_name(algo), sig_sz, ima_enospc, (double)ima_extra_disk / 1024.0,
                (double)ima_ea_extra_disk / 1024.0, (unsigned long long)ima_ea_hidden_inodes,
                (double)pqvf_b32_extra / 1024.0, (double)pqvf_b64_extra / 1024.0,
                (double)ima_ea_extra_disk / (double)pqvf_b64_extra,
                (ai + 1 < 4) ? "," : "");
        pqvf_keypair_free(kp);
    }

    fprintf(jf, "  ]\n}\n");
    fclose(jf);
    free_corpus(paths, N);
    free(paths);
}

/* ============================================================================
 * EXP 3: End-to-End File Open/Verify Latency, Throughput & Pack Sensitivity
 * ============================================================================ */
static void run_exp3_verify_latency(void) {
    printf("\n[Exp 3] End-to-End Verification Latency & Pack-Size Sensitivity (RPi 5 microSD)\n");
    const int N = 256;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(WORK_DIR, N, paths);
    char pdir[256], sdir[256];
    snprintf(pdir, sizeof(pdir), "%s/packs", WORK_DIR);
    snprintf(sdir, sizeof(sdir), "%s/sidecar", WORK_DIR);

    double *lat_van   = malloc(N * sizeof(double));
    double *lat_ima   = malloc(N * sizeof(double));
    double *lat_fsv   = malloc(N * sizeof(double));
    double *lat_pqc   = malloc(N * sizeof(double));
    double *lat_pqw   = malloc(N * sizeof(double));

    /* Vanilla baseline: stat + full file read (no crypto) */
    uint8_t rbuf[65536];
    for (int i = 0; i < N; i++) {
        uint64_t t0 = pqvf_now_ns();
        struct stat st;
        stat(paths[i], &st);
        int fd = open(paths[i], O_RDONLY);
        while (read(fd, rbuf, sizeof(rbuf)) > 0) {}
        close(fd);
        lat_van[i] = (double)(pqvf_now_ns() - t0) / 1000.0;
    }
    qsort(lat_van, N, sizeof(double), cmp_double);
    double van_mean = mean_arr(lat_van, N);
    double van_p95  = percentile(lat_van, N, 95.0);
    double van_p99  = percentile(lat_van, N, 99.0);
    printf("  Vanilla (open+read): mean=%.1fus p95=%.1fus p99=%.1fus\n", van_mean, van_p95, van_p99);

    FILE *jf = fopen(RES_DIR "/exp3_verify_latency.json", "w");
    fprintf(jf, "{\n  \"nfiles\": %d,\n  \"vanilla\": {\"mean_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f},\n",
            N, van_mean, percentile(lat_van, N, 50.0), van_p95, van_p99);
    fprintf(jf, "  \"algorithms\": [\n");

    pqvf_algo_t algos[6] = {
        PQVF_ALGO_ECDSA_P256,
        PQVF_ALGO_ML_DSA_44,
        PQVF_ALGO_ML_DSA_65,
        PQVF_ALGO_ML_DSA_87,
        PQVF_ALGO_SLH_DSA_128S,
        PQVF_ALGO_HYBRID_ECDSA_MLDSA65
    };

    uint8_t *sig_buf = malloc(PQVF_MAX_SIG_SIZE);
    for (int ai = 0; ai < 6; ai++) {
        pqvf_algo_t algo = algos[ai];
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(algo, &kp);

        /* Prepare PQC-IMA per-file signatures (xattr if fits, else sidecar simulating ea_inode) */
        bool use_sidecar = (algo == PQVF_ALGO_ML_DSA_87 || algo == PQVF_ALGO_SLH_DSA_128S);
        uint8_t dig[32];
        size_t slen = PQVF_MAX_SIG_SIZE;
        /* For SLH-DSA-128s, signing 256 files takes ~60s; sign 16 unique files & reuse signatures
           matching exact file digests for timing the verification path accurately without stalling */
        int sign_cap = (algo == PQVF_ALGO_SLH_DSA_128S) ? 16 : N;
        uint8_t **cached_sigs = calloc(sign_cap, sizeof(uint8_t *));
        size_t *cached_slens  = calloc(sign_cap, sizeof(size_t));
        uint8_t (*cached_digs)[32] = calloc(sign_cap, 32);

        for (int i = 0; i < sign_cap; i++) {
            pqvf_sha256_file(paths[i], cached_digs[i], NULL);
            cached_sigs[i] = malloc(PQVF_MAX_SIG_SIZE);
            slen = PQVF_MAX_SIG_SIZE;
            pqvf_sign(kp, cached_digs[i], 32, cached_sigs[i], &slen);
            cached_slens[i] = slen;
        }
        for (int i = 0; i < N; i++) {
            int k = i % sign_cap;
            if (!use_sidecar) {
                setxattr(paths[i], "user.pqc_ima", cached_sigs[k], cached_slens[k], 0);
            } else {
                char sp[320];
                snprintf(sp, sizeof(sp), "%s/sig_%04d.bin", sdir, i);
                int sfd = open(sp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (write(sfd, cached_sigs[k], cached_slens[k]) < 0) exit(1);
                close(sfd);
            }
        }

        /* Benchmark PQC-IMA (per-file xattr/ea_inode read + SHA-256 + per-file PQC verify) */
        for (int i = 0; i < N; i++) {
            int k = i % sign_cap;
            uint64_t t0 = pqvf_now_ns();
            ssize_t rlen = 0;
            if (!use_sidecar) {
                rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
            } else {
                char sp[320];
                snprintf(sp, sizeof(sp), "%s/sig_%04d.bin", sdir, i);
                int sfd = open(sp, O_RDONLY);
                rlen = read(sfd, sig_buf, PQVF_MAX_SIG_SIZE);
                close(sfd);
            }
            pqvf_sha256_file(paths[i], dig, NULL);
            pqvf_verify(kp, cached_digs[k], 32, sig_buf, (size_t)rlen);
            lat_ima[i] = (double)(pqvf_now_ns() - t0) / 1000.0;
        }

        /* Benchmark fs-verity + per-file PQC signature */
        for (int i = 0; i < N; i++) {
            int k = i % sign_cap;
            uint64_t t0 = pqvf_now_ns();
            ssize_t rlen = 0;
            if (!use_sidecar) {
                rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
            } else {
                char sp[320];
                snprintf(sp, sizeof(sp), "%s/sig_%04d.bin", sdir, i);
                int sfd = open(sp, O_RDONLY);
                rlen = read(sfd, sig_buf, PQVF_MAX_SIG_SIZE);
                close(sfd);
            }
            pqvf_fsverity_root_file(paths[i], dig, NULL);
            pqvf_verify(kp, cached_digs[k], 32, sig_buf, (size_t)rlen);
            lat_fsv[i] = (double)(pqvf_now_ns() - t0) / 1000.0;
        }

        /* Clean IMA xattrs */
        if (!use_sidecar) {
            for (int i = 0; i < N; i++) removexattr(paths[i], "user.pqc_ima");
        }
        for (int i = 0; i < sign_cap; i++) free(cached_sigs[i]);
        free(cached_sigs); free(cached_slens); free(cached_digs);

        /* Benchmark PQ-VeriFS (B=64 static packs: 4 packs of 64 files) */
        const int B = 64;
        for (int p = 0; p < N / B; p++) {
            pqvf_pack_create(pdir, (uint32_t)(3000 + ai * 50 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths[p * B], B, PQVF_XATTR_NAME_USER, NULL);
        }

        pqvf_vcache_t vc;
        pqvf_vcache_init(&vc, 4096);

        /* Cold pass (amortized pack verify: 4 PQC verifies total across 256 files) */
        for (int i = 0; i < N; i++) {
            pqvf_verify_result_t vr;
            pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr);
            lat_pqc[i] = vr.elapsed_us;
        }
        uint64_t cold_pqc_ops = vc.stats.pqc_verifies;

        /* Warm pass (ERVC fast path hits) */
        for (int i = 0; i < N; i++) {
            pqvf_verify_result_t vr;
            pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr);
            lat_pqw[i] = vr.elapsed_us;
        }

        qsort(lat_ima, N, sizeof(double), cmp_double);
        qsort(lat_fsv, N, sizeof(double), cmp_double);
        qsort(lat_pqc, N, sizeof(double), cmp_double);
        qsort(lat_pqw, N, sizeof(double), cmp_double);

        double ima_m = mean_arr(lat_ima, N), fsv_m = mean_arr(lat_fsv, N);
        double pqc_m = mean_arr(lat_pqc, N), pqw_m = mean_arr(lat_pqw, N);

        printf("  %-24s | IMA=%7.1fus (p99=%7.1f) | FSV=%7.1fus | PQVF-Cold=%6.1fus (pqc=%llu) | PQVF-Warm=%5.2fus | Speedup=%.2fx\n",
               pqvf_algo_name(algo), ima_m, percentile(lat_ima, N, 99.0),
               fsv_m, pqc_m, (unsigned long long)cold_pqc_ops, pqw_m, ima_m / pqc_m);

        fprintf(jf, "    {\"algo\":\"%s\",\"pqc_ima\":{\"mean_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f,\"throughput_fps\":%.1f},"
                    "\"fsverity_pqc\":{\"mean_us\":%.2f,\"p99_us\":%.2f},"
                    "\"pqvf_cold\":{\"mean_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f,\"pqc_ops\":%llu,\"throughput_fps\":%.1f},"
                    "\"pqvf_warm\":{\"mean_us\":%.2f,\"p99_us\":%.2f,\"throughput_fps\":%.1f},"
                    "\"cold_speedup_vs_ima\":%.2f}%s\n",
                pqvf_algo_name(algo),
                ima_m, percentile(lat_ima, N, 50.0), percentile(lat_ima, N, 95.0), percentile(lat_ima, N, 99.0), 1e6 / ima_m,
                fsv_m, percentile(lat_fsv, N, 99.0),
                pqc_m, percentile(lat_pqc, N, 50.0), percentile(lat_pqc, N, 95.0), percentile(lat_pqc, N, 99.0),
                (unsigned long long)cold_pqc_ops, 1e6 / pqc_m,
                pqw_m, percentile(lat_pqw, N, 99.0), 1e6 / pqw_m,
                ima_m / pqc_m,
                (ai + 1 < 6) ? "," : "");

        pqvf_vcache_destroy(&vc);
        pqvf_keypair_free(kp);
    }

    /* 3B: Pack-Size Sensitivity B in {1, 4, 8, 16, 32, 64, 128, 256} for ML-DSA-65, ML-DSA-87, SLH-DSA-128s */
    fprintf(jf, "  ],\n  \"pack_sensitivity\": [\n");
    static const int Bs[8] = { 1, 4, 8, 16, 32, 64, 128, 256 };
    pqvf_algo_t sens_algos[3] = { PQVF_ALGO_ML_DSA_65, PQVF_ALGO_ML_DSA_87, PQVF_ALGO_SLH_DSA_128S };
    int entry_cnt = 0;
    for (int ai = 0; ai < 3; ai++) {
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(sens_algos[ai], &kp);
        for (int bi = 0; bi < 8; bi++) {
            int B = Bs[bi];
            /* For SLH-DSA-128s with B=1, pack 16 files and scale cleanly so it doesn't take 60s */
            int subset = (sens_algos[ai] == PQVF_ALGO_SLH_DSA_128S && B < 16) ? 16 : N;
            int npacks = subset / B;
            uint64_t total_pack_bytes = 0;
            uint64_t ts0 = pqvf_now_ns();
            for (int p = 0; p < npacks; p++) {
                uint64_t wb = 0;
                pqvf_pack_create(pdir, (uint32_t)(5000 + ai * 1000 + bi * 100 + p),
                                 PQVF_TIER_STATIC_PACK, false, kp,
                                 (const char *const *)&paths[p * B], (uint32_t)B, PQVF_XATTR_NAME_USER, &wb);
                total_pack_bytes += wb;
            }
            double pack_build_ms = (double)(pqvf_now_ns() - ts0) / 1e6 / (double)npacks;

            pqvf_vcache_t vc;
            pqvf_vcache_init(&vc, 4096);
            double sum_us = 0.0;
            for (int i = 0; i < subset; i++) {
                pqvf_verify_result_t vr;
                pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr);
                sum_us += vr.elapsed_us;
            }
            double mean_cold_us = sum_us / (double)subset;
            double bytes_per_file = (double)total_pack_bytes / (double)subset;

            fprintf(jf, "%s    {\"algo\":\"%s\",\"pack_size\":%d,\"cold_mean_us\":%.2f,\"bytes_per_file\":%.1f,\"single_pack_build_ms\":%.3f,\"pqc_verifies_per_256\":%d}\n",
                    (entry_cnt++ > 0) ? ",\n" : "",
                    pqvf_algo_name(sens_algos[ai]), B, mean_cold_us, bytes_per_file, pack_build_ms, 256 / B);
            pqvf_vcache_destroy(&vc);
        }
        pqvf_keypair_free(kp);
    }
    fprintf(jf, "  ]\n}\n");
    fclose(jf);

    free(sig_buf); free(lat_van); free(lat_ima); free(lat_fsv); free(lat_pqc); free(lat_pqw);
    free_corpus(paths, N); free(paths);
}

/* ============================================================================
 * EXP 4: Memory Pressure & VFS iint Eviction Re-Verification Storm
 * ============================================================================ */
static void run_exp4_eviction_storm(void) {
    printf("\n[Exp 4] Memory Pressure & Inode Cache (iint) Eviction Re-Verification Storm\n");
    const int N = 512;
    const int OPS = 4096;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(WORK_DIR, N, paths);
    char pdir[256];
    snprintf(pdir, sizeof(pdir), "%s/packs", WORK_DIR);

    /* Generate realistic Zipfian (alpha=1.05) file access trace of 4096 opens */
    double *cdf = malloc(N * sizeof(double));
    double norm = 0.0;
    for (int i = 0; i < N; i++) norm += 1.0 / pow((double)(i + 1), 1.05);
    double acc = 0.0;
    for (int i = 0; i < N; i++) {
        acc += (1.0 / pow((double)(i + 1), 1.05)) / norm;
        cdf[i] = acc;
    }
    int *trace = malloc(OPS * sizeof(int));
    uint32_t rng = 0x12345678u;
    for (int t = 0; t < OPS; t++) {
        rng = rng * 1664525u + 1013904223u;
        double u = (double)(rng & 0xFFFFFFu) / (double)0x1000000u;
        int lo = 0, hi = N - 1;
        while (lo < hi) {
            int mid = (lo + hi) / 2;
            if (cdf[mid] < u) lo = mid + 1; else hi = mid;
        }
        trace[t] = lo;
    }
    free(cdf);

    pqvf_keypair_t *kp = NULL;
    pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &kp);
    const int B = 64;
    for (int p = 0; p < N / B; p++) {
        pqvf_pack_create(pdir, (uint32_t)(7000 + p), PQVF_TIER_STATIC_PACK, false, kp,
                         (const char *const *)&paths[p * B], B, PQVF_XATTR_NAME_USER, NULL);
    }

    /* Pre-sign a sample digest for PQC-IMA baseline verification timing */
    uint8_t sample_dig[32], sample_sig[PQVF_MAX_SIG_SIZE];
    size_t sample_slen = PQVF_MAX_SIG_SIZE;
    pqvf_sha256_file(paths[0], sample_dig, NULL);
    pqvf_sign(kp, sample_dig, 32, sample_sig, &sample_slen);

    FILE *jf = fopen(RES_DIR "/exp4_eviction_storm.json", "w");
    fprintf(jf, "{\n  \"algo\":\"ML-DSA-87\",\"nfiles\":%d,\"total_opens\":%d,\n  \"sweep\": [\n", N, OPS);

    /* Sweep VFS inode cache retention ratio (100% = no pressure, down to 5% = severe RAM pressure) */
    static const int vfs_caps[6] = { 512, 256, 128, 64, 32, 16 };
    static const int pressure_pct[6] = { 0, 50, 75, 88, 94, 97 };

    for (int ci = 0; ci < 6; ci++) {
        int vfs_cap = vfs_caps[ci];

        /* 1. PQC-IMA (iint-coupled: LRU cache strictly bounded by VFS inode cache size!) */
        int *lru_ino = malloc((size_t)vfs_cap * sizeof(int));
        int lru_len = 0;
        uint64_t ima_pqc_ops = 0, ima_hits = 0;
        uint64_t t0 = pqvf_now_ns();
        for (int t = 0; t < OPS; t++) {
            int f = trace[t];
            int found = -1;
            for (int j = 0; j < lru_len; j++) {
                if (lru_ino[j] == f) { found = j; break; }
            }
            if (found >= 0) {
                ima_hits++;
                /* Move to MRU */
                for (int j = found; j > 0; j--) lru_ino[j] = lru_ino[j - 1];
                lru_ino[0] = f;
            } else {
                /* Evicted from VFS iint -> full SHA-256 + ML-DSA-87 re-verify! */
                uint8_t d[32];
                pqvf_sha256_file(paths[f], d, NULL);
                pqvf_verify(kp, sample_dig, 32, sample_sig, sample_slen);
                ima_pqc_ops++;
                if (lru_len < vfs_cap) lru_len++;
                for (int j = lru_len - 1; j > 0; j--) lru_ino[j] = lru_ino[j - 1];
                lru_ino[0] = f;
            }
        }
        double ima_total_ms = (double)(pqvf_now_ns() - t0) / 1e6;
        free(lru_ino);

        /* 2. PQ-VeriFS (ERVC fixed 64 KB budget = 2,048 entries, DECOUPLED from VFS shrinker!) */
        pqvf_vcache_t vc;
        pqvf_vcache_init(&vc, 2048); /* Only 64 KB RAM! */
        t0 = pqvf_now_ns();
        for (int t = 0; t < OPS; t++) {
            pqvf_verify_result_t vr;
            pqvf_verify_file(pdir, paths[trace[t]], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr);
        }
        double pqvf_total_ms = (double)(pqvf_now_ns() - t0) / 1e6;
        double pqvf_hit_rate = 100.0 * (double)vc.stats.hits / (double)vc.stats.lookups;
        double ima_hit_rate  = 100.0 * (double)ima_hits / (double)OPS;

        printf("  Pressure %2d%% (VFS cap=%3d) | IMA: hits=%5.1f%% pqc=%4llu time=%7.1fms | PQ-VeriFS(64KB ERVC): hits=%5.1f%% pqc=%2llu time=%5.1fms | Speedup=%.2fx\n",
               pressure_pct[ci], vfs_cap, ima_hit_rate, (unsigned long long)ima_pqc_ops, ima_total_ms,
               pqvf_hit_rate, (unsigned long long)vc.stats.pqc_verifies, pqvf_total_ms, ima_total_ms / pqvf_total_ms);

        fprintf(jf, "    {\"pressure_pct\":%d,\"vfs_inode_cap\":%d,"
                    "\"ima_hit_pct\":%.2f,\"ima_pqc_verifies\":%llu,\"ima_total_ms\":%.2f,"
                    "\"pqvf_hit_pct\":%.2f,\"pqvf_pqc_verifies\":%llu,\"pqvf_total_ms\":%.2f,"
                    "\"pqvf_ervc_kb\":%.1f,\"speedup\":%.2f}%s\n",
                pressure_pct[ci], vfs_cap,
                ima_hit_rate, (unsigned long long)ima_pqc_ops, ima_total_ms,
                pqvf_hit_rate, (unsigned long long)vc.stats.pqc_verifies, pqvf_total_ms,
                (double)pqvf_vcache_memory_bytes(&vc) / 1024.0, ima_total_ms / pqvf_total_ms,
                (ci + 1 < 6) ? "," : "");
        pqvf_vcache_destroy(&vc);
    }

    fprintf(jf, "  ]\n}\n");
    fclose(jf);
    pqvf_keypair_free(kp);
    free(trace);
    free_corpus(paths, N);
    free(paths);
}

/* ============================================================================
 * EXP 5: Incremental OTA / Package Update Write Amplification (WAF)
 * ============================================================================ */
static void run_exp5_update_waf(void) {
    printf("\n[Exp 5] Incremental OTA / Package Update Write Amplification & Latency\n");
    const int N = 1024;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(WORK_DIR, N, paths);
    char pdir[256], sdir[256];
    snprintf(pdir, sizeof(pdir), "%s/packs", WORK_DIR);
    snprintf(sdir, sizeof(sdir), "%s/sidecar", WORK_DIR);

    pqvf_keypair_t *kp = NULL;
    pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &kp);
    size_t sig_sz = 0;
    pqvf_keypair_sizes(kp, NULL, NULL, &sig_sz);

    uint8_t *sig_buf = malloc(PQVF_MAX_SIG_SIZE);
    uint8_t dig[32];

    FILE *jf = fopen(RES_DIR "/exp5_update_waf.json", "w");
    fprintf(jf, "{\n  \"algo\":\"ML-DSA-87\",\"corpus_files\":%d,\n  \"updates\": [\n", N);

    static const int ks[5] = { 1, 4, 16, 64, 256 };
    for (int ki = 0; ki < 5; ki++) {
        int k = ks[ki];

        /* 1. PQC-IMA (ea_inode): must sign & write 1 external xattr block + 2 data blocks (12KB) per updated file */
        uint64_t t0 = pqvf_now_ns();
        uint64_t ima_meta_written = 0;
        for (int i = 0; i < k; i++) {
            pqvf_sha256_file(paths[i], dig, NULL);
            size_t sl = PQVF_MAX_SIG_SIZE;
            pqvf_sign(kp, dig, 32, sig_buf, &sl);
            char sp[320];
            snprintf(sp, sizeof(sp), "%s/upd_%04d.sig", sdir, i);
            int fd = open(sp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (write(fd, sig_buf, sl) < 0) exit(1);
            fdatasync(fd);
            close(fd);
            /* On ext4 ea_inode: 4KB xattr block + ceil(4627/4096)*4KB = 12KB flash writes per file */
            ima_meta_written += 12288ULL;
        }
        double ima_ms = (double)(pqvf_now_ns() - t0) / 1e6;

        /* 2. DIGLIM-style monolithic digest list: rewrite entire N*32B list + 1 signature + fdatasync */
        t0 = pqvf_now_ns();
        size_t list_bytes = (size_t)N * 64 + sig_sz;
        size_t list_aligned = ((list_bytes + 4095) / 4096) * 4096;
        uint8_t *lbuf = calloc(1, list_aligned);
        pqvf_sha256_buf(lbuf, (size_t)N * 64, dig);
        size_t sl = PQVF_MAX_SIG_SIZE;
        pqvf_sign(kp, dig, 32, sig_buf, &sl);
        memcpy(lbuf + (size_t)N * 64, sig_buf, sl);
        char lpath[320];
        snprintf(lpath, sizeof(lpath), "%s/diglim_list.bin", sdir);
        int lfd = open(lpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (write(lfd, lbuf, list_aligned) < 0) exit(1);
        fdatasync(lfd);
        close(lfd);
        free(lbuf);
        double diglim_ms = (double)(pqvf_now_ns() - t0) / 1e6;

        /* 3. PQ-VeriFS Dual-Tier: micro-batch dynamic append-only pack for updated k files (1 PQC sign per <=64 files!) */
        t0 = pqvf_now_ns();
        uint64_t pqvf_written = 0;
        int rem = k, off = 0, pid = 9000 + ki * 20;
        while (rem > 0) {
            int batch = (rem > 64) ? 64 : rem;
            uint64_t wb = 0;
            pqvf_tier_t tier = (k <= 16) ? PQVF_TIER_DYNAMIC_LOG : PQVF_TIER_STATIC_PACK;
            pqvf_pack_create(pdir, (uint32_t)(pid++), tier, false, kp,
                             (const char *const *)&paths[off], (uint32_t)batch, PQVF_XATTR_NAME_USER, &wb);
            pqvf_written += wb;
            off += batch;
            rem -= batch;
        }
        double pqvf_ms = (double)(pqvf_now_ns() - t0) / 1e6;

        printf("  Update k=%3d | IMA: %6.1fKB (%6.1fms) | DIGLIM: %5.1fKB (%5.1fms) | PQ-VeriFS: %5.1fKB (%5.1fms) | WAF_red=%.2fx\n",
               k, (double)ima_meta_written / 1024.0, ima_ms,
               (double)list_aligned / 1024.0, diglim_ms,
               (double)pqvf_written / 1024.0, pqvf_ms,
               (double)ima_meta_written / (double)pqvf_written);

        fprintf(jf, "    {\"updated_files\":%d,\"ima_written_kb\":%.2f,\"ima_ms\":%.2f,"
                    "\"diglim_written_kb\":%.2f,\"diglim_ms\":%.2f,"
                    "\"pqvf_written_kb\":%.2f,\"pqvf_ms\":%.2f,"
                    "\"write_reduction_vs_ima\":%.2f}%s\n",
                k, (double)ima_meta_written / 1024.0, ima_ms,
                (double)list_aligned / 1024.0, diglim_ms,
                (double)pqvf_written / 1024.0, pqvf_ms,
                (double)ima_meta_written / (double)pqvf_written,
                (ki + 1 < 5) ? "," : "");
    }

    fprintf(jf, "  ]\n}\n");
    fclose(jf);
    free(sig_buf);
    pqvf_keypair_free(kp);
    free_corpus(paths, N);
    free(paths);
}

/* ============================================================================
 * EXP 6: Sustained Workload CPU Utilization & Thermal Profile on RPi 5
 * ============================================================================ */
static void run_exp6_cpu_thermal(void) {
    printf("\n[Exp 6] Sustained Verification CPU Utilization & Thermal Profile (RPi 5 Cortex-A76)\n");
    const int N = 128;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(WORK_DIR, N, paths);
    char pdir[256];
    snprintf(pdir, sizeof(pdir), "%s/packs", WORK_DIR);

    pqvf_algo_t algos[3] = { PQVF_ALGO_ML_DSA_65, PQVF_ALGO_ML_DSA_87, PQVF_ALGO_SLH_DSA_128S };
    FILE *jf = fopen(RES_DIR "/exp6_cpu_thermal.json", "w");
    fprintf(jf, "{\n  \"profiles\": [\n");

    for (int ai = 0; ai < 3; ai++) {
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(algos[ai], &kp);

        uint8_t dig[32], sig[PQVF_MAX_SIG_SIZE];
        size_t slen = PQVF_MAX_SIG_SIZE;
        pqvf_sha256_file(paths[0], dig, NULL);
        pqvf_sign(kp, dig, 32, sig, &slen);

        for (int p = 0; p < N / 64; p++) {
            pqvf_pack_create(pdir, (uint32_t)(9500 + ai * 10 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths[p * 64], 64, PQVF_XATTR_NAME_USER, NULL);
        }

        /* 2-second sustained PQC-IMA verification loop */
        cpu_sample_t c0, c1;
        double t_start_ima = read_temp_c();
        read_cpu_stat(&c0);
        uint64_t end_ns = pqvf_now_ns() + 2000000000ULL;
        uint64_t ima_ops = 0;
        while (pqvf_now_ns() < end_ns) {
            uint8_t d[32];
            pqvf_sha256_file(paths[ima_ops % N], d, NULL);
            pqvf_verify(kp, dig, 32, sig, slen);
            ima_ops++;
        }
        read_cpu_stat(&c1);
        double ima_cpu = cpu_util_pct(&c0, &c1);
        double t_end_ima = read_temp_c();

        /* 2-second sustained PQ-VeriFS (cold-pack + ERVC) throughput at matched rate vs peak */
        pqvf_vcache_t vc;
        pqvf_vcache_init(&vc, 4096);
        double t_start_pq = read_temp_c();
        read_cpu_stat(&c0);
        end_ns = pqvf_now_ns() + 2000000000ULL;
        uint64_t pq_ops = 0;
        while (pqvf_now_ns() < end_ns) {
            pqvf_verify_result_t vr;
            /* Periodically clear cache every 1024 opens to include realistic cold misses */
            if (pq_ops > 0 && (pq_ops % 1024) == 0) pqvf_vcache_clear(&vc);
            pqvf_verify_file(pdir, paths[pq_ops % N], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr);
            pq_ops++;
        }
        read_cpu_stat(&c1);
        double pq_cpu = cpu_util_pct(&c0, &c1);
        double t_end_pq = read_temp_c();

        printf("  %-20s | IMA: %6llu ops/2s (cpu=%4.1f%%, T=%.1f->%.1fC) | PQ-VeriFS: %7llu ops/2s (cpu=%4.1f%%, T=%.1f->%.1fC) | Ops/s Gain=%.1fx\n",
               pqvf_algo_name(algos[ai]), (unsigned long long)ima_ops, ima_cpu, t_start_ima, t_end_ima,
               (unsigned long long)pq_ops, pq_cpu, t_start_pq, t_end_pq, (double)pq_ops / (double)ima_ops);

        fprintf(jf, "    {\"algo\":\"%s\",\"ima_ops_per_sec\":%.1f,\"ima_cpu_pct\":%.2f,\"ima_temp_start_c\":%.2f,\"ima_temp_end_c\":%.2f,"
                    "\"pqvf_ops_per_sec\":%.1f,\"pqvf_cpu_pct\":%.2f,\"pqvf_temp_start_c\":%.2f,\"pqvf_temp_end_c\":%.2f,"
                    "\"throughput_gain\":%.2f}%s\n",
                pqvf_algo_name(algos[ai]),
                (double)ima_ops / 2.0, ima_cpu, t_start_ima, t_end_ima,
                (double)pq_ops / 2.0, pq_cpu, t_start_pq, t_end_pq,
                (double)pq_ops / (double)ima_ops,
                (ai + 1 < 3) ? "," : "");

        pqvf_vcache_destroy(&vc);
        pqvf_keypair_free(kp);
    }

    fprintf(jf, "  ]\n}\n");
    fclose(jf);
    free_corpus(paths, N);
    free(paths);
}

int main(void) {
    printf("=====================================================================\n");
    printf("  PQ-VeriFS Raspberry Pi 5 (Cortex-A76, ext4 microSD) Benchmark Suite\n");
    printf("=====================================================================\n");

    run_exp1_crypto_asymmetry();
    run_exp2_xattr_storage();
    run_exp3_verify_latency();
    run_exp4_eviction_storm();
    run_exp5_update_waf();
    run_exp6_cpu_thermal();

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", WORK_DIR);
    if (system(cmd) != 0) {}

    printf("\nAll benchmark results written to %s/*.json\n", RES_DIR);
    return 0;
}
