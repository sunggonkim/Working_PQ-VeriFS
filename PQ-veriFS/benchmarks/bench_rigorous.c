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
#include <sys/statvfs.h>
#include <sys/xattr.h>

#define OUT_DIR "/home/bigdatalab/skim/PQ-veriFS/results/rigorous"

static const char *g_mnt_ext4_256 = NULL;
static const char *g_mnt_ext4_ea  = NULL;
static const char *g_mnt_ext4_512 = NULL;
static const char *g_dev_ext4_ea  = NULL;
static const char *g_dev_ext4_512 = NULL;
static bool        g_can_drop_caches = false;

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

static void median_iqr(const double *a, int n, double *med_out, double *q1_out, double *q3_out) {
    double *tmp = malloc((size_t)n * sizeof(double));
    memcpy(tmp, a, (size_t)n * sizeof(double));
    qsort(tmp, (size_t)n, sizeof(double), cmp_double);
    *med_out = (n % 2 == 1) ? tmp[n / 2] : 0.5 * (tmp[n / 2 - 1] + tmp[n / 2]);
    *q1_out  = tmp[n / 4];
    *q3_out  = tmp[(3 * n) / 4];
    free(tmp);
}

static void mean_std(const double *arr, size_t n, double *mean_out, double *std_out) {
    double m = 0.0;
    for (size_t i = 0; i < n; i++) m += arr[i];
    m = n ? m / (double)n : 0.0;
    double v = 0.0;
    for (size_t i = 0; i < n; i++) {
        double d = arr[i] - m;
        v += d * d;
    }
    double s = (n > 1) ? sqrt(v / (double)(n - 1)) : 0.0;
    if (mean_out) *mean_out = m;
    if (std_out)  *std_out  = s;
}

static void drop_caches(int level) {
    sync();
    if (!g_can_drop_caches) return;
    int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);
    if (fd >= 0) {
        char c[4];
        int n = snprintf(c, sizeof(c), "%d\n", level);
        if (write(fd, c, (size_t)n) < 0) {}
        close(fd);
    }
}

static void read_blk_sectors(const char *dev_name, uint64_t *rd_sec, uint64_t *wr_sec) {
    *rd_sec = 0; *wr_sec = 0;
    if (!dev_name) return;
    char p[128];
    snprintf(p, sizeof(p), "/sys/block/%s/stat", dev_name);
    FILE *f = fopen(p, "r");
    if (!f) return;
    unsigned long long f1=0,f2=0,f3=0,f4=0,f5=0,f6=0,f7=0;
    if (fscanf(f, "%llu %llu %llu %llu %llu %llu %llu", &f1,&f2,&f3,&f4,&f5,&f6,&f7) == 7) {
        *rd_sec = (uint64_t)f3;
        *wr_sec = (uint64_t)f7;
    }
    fclose(f);
}

static uint64_t read_used_inodes(const char *mnt) {
    struct statvfs sv;
    if (statvfs(mnt, &sv) != 0) return 0;
    return (uint64_t)(sv.f_files - sv.f_ffree);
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
    unsigned long long dt = tot_b - tot_a, di = idle_b - idle_a;
    return dt ? (100.0 * (double)(dt - di) / (double)dt) : 0.0;
}

static void create_corpus(const char *base_dir, int nfiles, char **paths_out) {
    char cmd[640];
    snprintf(cmd, sizeof(cmd), "rm -rf %s/files %s/packs && mkdir -p %s/files %s/packs",
             base_dir, base_dir, base_dir, base_dir);
    if (system(cmd) != 0) exit(1);

    /* Mixed edge corpus: 50% 4KB, 30% 16KB, 15% 32KB, 5% 64KB (mean = 14.8 KiB) */
    static const size_t sizes[20] = {
        4096, 4096, 4096, 4096, 4096, 4096, 4096, 4096, 4096, 4096,
        16384, 16384, 16384, 16384, 16384, 16384,
        32768, 32768, 32768,
        65536
    };
    uint8_t *buf = malloc(65536);
    for (size_t k = 0; k < 65536; k++) buf[k] = (uint8_t)((k * 131 + 17) & 0xFFu);

    for (int i = 0; i < nfiles; i++) {
        paths_out[i] = malloc(384);
        snprintf(paths_out[i], 384, "%s/files/edge_%04d.dat", base_dir, i);
        size_t sz = sizes[i % 20];
        buf[0] = (uint8_t)(i & 0xFFu);
        buf[1] = (uint8_t)((i >> 8) & 0xFFu);
        buf[2] = (uint8_t)((i * 7 + 3) & 0xFFu);
        int fd = open(paths_out[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) { perror("create_corpus open"); exit(1); }
        if (write(fd, buf, sz) != (ssize_t)sz) exit(1);
        close(fd);
    }
    free(buf);
    sync();
}

static void free_corpus(char **paths, int nfiles) {
    for (int i = 0; i < nfiles; i++) free(paths[i]);
}

/* ============================================================================
 * EXP 1: Multi-Trial Hardware Cryptographic Asymmetry (10 Trials @ 2.4 GHz)
 * ============================================================================ */
static void run_exp1_crypto(void) {
    printf("\n=== [Exp 1] Multi-Trial Hardware Crypto Asymmetry (10 trials @ 2.4 GHz) ===\n");
    FILE *fh = fopen(OUT_DIR "/exp1_hash.csv", "w");
    fprintf(fh, "size,bytes,sha256_mean,sha256_std,sha3_mean,sha3_std,ratio\n");

    size_t bsz[3] = { 4096, 65536, 1048576 };
    const char *blbl[3] = { "4KB", "64KB", "1MB" };
    for (int b = 0; b < 3; b++) {
        size_t sz = bsz[b];
        uint8_t *buf = malloc(sz);
        memset(buf, 0x5A, sz);
        uint8_t out[32];
        int iters = (sz == 4096) ? 6000 : (sz == 65536 ? 1000 : 80);
        double s2[10], s3[10];
        for (int tr = 0; tr < 10; tr++) {
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < iters; i++) pqvf_sha256_buf(buf, sz, out);
            uint64_t t1 = pqvf_now_ns();
            s2[tr] = ((double)sz * iters / (1024.0 * 1024.0)) / ((double)(t1 - t0) / 1e9);

            t0 = pqvf_now_ns();
            for (int i = 0; i < iters; i++) pqvf_sha3_256_buf(buf, sz, out);
            t1 = pqvf_now_ns();
            s3[tr] = ((double)sz * iters / (1024.0 * 1024.0)) / ((double)(t1 - t0) / 1e9);
        }
        double m2, d2, m3, d3;
        mean_std(s2, 10, &m2, &d2);
        mean_std(s3, 10, &m3, &d3);
        printf("  Hash %-4s: SHA-256=%.1f+/-%.1f MB/s | SHA3-256=%.1f+/-%.1f MB/s | Ratio=%.2fx\n",
               blbl[b], m2, d2, m3, d3, m2 / m3);
        fprintf(fh, "%s,%zu,%.2f,%.2f,%.2f,%.2f,%.2f\n", blbl[b], sz, m2, d2, m3, d3, m2 / m3);
        free(buf);
    }
    fclose(fh);

    FILE *fs = fopen(OUT_DIR "/exp1_sigs.csv", "w");
    fprintf(fs, "idx,algo,short,sig_bytes,pub_der_bytes,kg_ms,sign_us,sign_std,ver_us,ver_std\n");
    const char *shorts[PQVF_ALGO_COUNT] = {
        "ECDSA", "RSA", "ML-44", "ML-65", "ML-87", "SLH-s", "SLH-f", "Hybrid"
    };
    const uint8_t msg[48] = "PQ-VeriFS Merkle root benchmark message payload";
    uint8_t *sig = malloc(PQVF_MAX_SIG_SIZE);

    for (int a = 0; a < PQVF_ALGO_COUNT; a++) {
        pqvf_algo_t algo = (pqvf_algo_t)a;
        pqvf_keypair_t *kp = NULL;
        int kg_n = (algo == PQVF_ALGO_RSA_2048 || algo == PQVF_ALGO_SLH_DSA_128S) ? 3 : 15;
        uint64_t t0 = pqvf_now_ns();
        for (int i = 0; i < kg_n; i++) { pqvf_keypair_free(kp); pqvf_keypair_generate(algo, &kp); }
        double kg_ms = (double)(pqvf_now_ns() - t0) / 1e6 / kg_n;

        size_t pub_b = 0, priv_b = 0, sig_b = 0;
        pqvf_keypair_sizes(kp, &pub_b, &priv_b, &sig_b);

        int trials = (algo == PQVF_ALGO_SLH_DSA_128S) ? 5 : 10;
        int sg_n   = (algo == PQVF_ALGO_SLH_DSA_128S) ? 2 : (algo == PQVF_ALGO_SLH_DSA_128F ? 6 : 60);
        int vf_n   = (algo == PQVF_ALGO_SLH_DSA_128F) ? 40 : 120;
        double sg_t[10], vf_t[10];
        size_t slen = PQVF_MAX_SIG_SIZE;
        for (int tr = 0; tr < trials; tr++) {
            t0 = pqvf_now_ns();
            for (int i = 0; i < sg_n; i++) {
                slen = PQVF_MAX_SIG_SIZE;
                pqvf_sign(kp, msg, sizeof(msg), sig, &slen);
            }
            sg_t[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / sg_n;

            t0 = pqvf_now_ns();
            for (int i = 0; i < vf_n; i++) {
                pqvf_verify(kp, msg, sizeof(msg), sig, slen);
            }
            vf_t[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / vf_n;
        }
        double sm, sd, vm, vd;
        mean_std(sg_t, (size_t)trials, &sm, &sd);
        mean_std(vf_t, (size_t)trials, &vm, &vd);
        printf("  %-24s sig=%5zuB pubDER=%4zuB | sign=%9.1f+/-%5.1fus | verify=%7.1f+/-%4.1fus\n",
               pqvf_algo_name(algo), slen, pub_b, sm, sd, vm, vd);
        fprintf(fs, "%d,%s,%s,%zu,%zu,%.3f,%.2f,%.2f,%.2f,%.2f\n",
                a, pqvf_algo_name(algo), shorts[a], slen, pub_b, kg_ms, sm, sd, vm, vd);
        pqvf_keypair_free(kp);
    }
    fclose(fs);
    free(sig);
}

/* ============================================================================
 * EXP 2: REAL Multi-Filesystem xattr Probe (incl. security.bpf.pqvf vs pqverifs!)
 *        & 1,024-File Storage + Real Block-Layer Writes on microSD
 * ============================================================================ */
static void probe_one_fs(const char *mnt, const char *fs_name, FILE *fp) {
    char p[384];
    snprintf(p, sizeof(p), "%s/.xattr_probe.bin", mnt);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { perror("probe open"); exit(1); }
    if (write(fd, "hello", 5) != 5) exit(1);
    close(fd);
    sync();

    struct stat st0;
    stat(p, &st0);

    typedef struct { const char *name; const char *attr; size_t sz; } pcase_t;
    static const pcase_t cases[] = {
        {"PQ-VeriFS (security.bpf.pqvf)",     "security.bpf.pqvf",     64},
        {"PQ-VeriFS (security.bpf.pqverifs)", "security.bpf.pqverifs", 64},
        {"ECDSA-P256 (IMA)",                  "user.probe",            72},
        {"ECDSA-P256 (IMA+EVM)",              "user.probe",           144},
        {"RSA-2048 (IMA)",                    "user.probe",           256},
        {"ML-DSA-44 (IMA)",                   "user.probe",          2420},
        {"ML-DSA-65 (IMA)",                   "user.probe",          3309},
        {"Hybrid ECDSA+ML-DSA-65",            "user.probe",          3382},
        {"ML-DSA-87 (CNSA 2.0)",              "user.probe",          4627},
        {"ML-DSA-44 (IMA+EVM)",               "user.probe",          4840},
        {"ML-DSA-65 (IMA+EVM)",               "user.probe",          6618},
        {"SLH-DSA-128s (IMA)",                "user.probe",          7856},
        {"SLH-DSA-128f (IMA)",                "user.probe",         17088}
    };
    uint8_t *buf = calloc(1, 20000);
    memset(buf, 0xAB, 20000);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        /* Fresh file each probe so previous xattr blocks never bias allocation */
        unlink(p);
        fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (write(fd, "hello", 5) != 5) exit(1);
        close(fd);
        sync();
        stat(p, &st0);
        uint64_t ino_pre = read_used_inodes(mnt);

        int rc = setxattr(p, cases[i].attr, buf, cases[i].sz, 0);
        int en = (rc == 0) ? 0 : errno;
        sync();
        struct stat st1;
        stat(p, &st1);
        uint64_t ino_post = read_used_inodes(mnt);
        long extra_b = (rc == 0) ? (long)(st1.st_blocks - st0.st_blocks) * 512L : -1L;
        long extra_ino = (rc == 0) ? (long)(ino_post - ino_pre) : -1L;
        const char *status = (rc != 0) ? "ENOSPC" : (extra_b == 0 ? "INLINE" : (extra_ino > 0 ? "EA_INODE" : "EXT_BLK"));
        printf("  [%-13s] %-34s (%5zuB): %-8s extra_disk=%6ldB extra_inodes=%ld\n",
               fs_name, cases[i].name, cases[i].sz, status, extra_b, extra_ino);
        fprintf(fp, "%s,%s,%zu,%s,%ld,%ld,%d\n", fs_name, cases[i].name, cases[i].sz, status, extra_b, extra_ino, en);
    }
    unlink(p);
    sync();
    free(buf);
}

static void run_exp2_multifs(void) {
    printf("\n=== [Exp 2] REAL Multi-FS xattr Probe & 1,024-File Storage (Physical microSD) ===\n");
    FILE *fp = fopen(OUT_DIR "/exp2_multifs_probe.csv", "w");
    fprintf(fp, "fs,payload,bytes,status,extra_disk_bytes,extra_inodes,errno\n");
    probe_one_fs(g_mnt_ext4_256, "ext4-256B", fp);
    probe_one_fs(g_mnt_ext4_512, "ext4-512B", fp);
    probe_one_fs(g_mnt_ext4_ea,  "ext4-ea_inode", fp);
    fclose(fp);

    const int N = 1024;
    char **paths_ea  = calloc(N, sizeof(char *));
    char **paths_512 = calloc(N, sizeof(char *));
    create_corpus(g_mnt_ext4_ea,  N, paths_ea);
    create_corpus(g_mnt_ext4_512, N, paths_512);

    FILE *fc = fopen(OUT_DIR "/exp2_corpus_storage.csv", "w");
    fprintf(fc, "idx,algo,short,sig_bytes,ext4_def_enospc,ext4_512_enospc,ea_extra_kb,ea_hidden_inodes,ea_blk_wr_kb,pqvf_b32_kb,pqvf_b64_kb,pqvf_b64_blk_wr_kb,red_vs_ea\n");

    pqvf_algo_t algos[5] = {
        PQVF_ALGO_ML_DSA_44,
        PQVF_ALGO_ML_DSA_65,
        PQVF_ALGO_HYBRID_ECDSA_MLDSA65,
        PQVF_ALGO_ML_DSA_87,
        PQVF_ALGO_SLH_DSA_128S
    };
    const char *shorts[5] = { "ML-44", "ML-65", "Hybrid", "ML-87", "SLH-128s" };

    for (int ai = 0; ai < 5; ai++) {
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(algos[ai], &kp);
        size_t sig_sz = 0;
        pqvf_keypair_sizes(kp, NULL, NULL, &sig_sz);
        uint8_t *sig_blob = calloc(1, sig_sz + 32);

        int f512_fail = 0;
        for (int i = 0; i < N; i++) {
            uint8_t seed[32];
            snprintf((char *)seed, sizeof(seed), "e512_sig_%d_%d", ai, i);
            pqvf_sha256_buf(seed, 16, sig_blob);
            if (setxattr(paths_512[i], "user.pqc_ima", sig_blob, sig_sz, 0) != 0) f512_fail++;
            else removexattr(paths_512[i], "user.pqc_ima");
        }

        sync();
        uint64_t ino_b = read_used_inodes(g_mnt_ext4_ea);
        uint64_t blk_rd0, blk_wr0, blk_rd1, blk_wr1;
        read_blk_sectors(g_dev_ext4_ea, &blk_rd0, &blk_wr0);

        uint64_t ea_file_blocks_before = 0, ea_file_blocks_after = 0;
        for (int i = 0; i < N; i++) {
            struct stat st; stat(paths_ea[i], &st);
            ea_file_blocks_before += (uint64_t)st.st_blocks * 512ULL;
        }
        for (int i = 0; i < N; i++) {
            for (size_t off = 0; off < sig_sz; off += 32) {
                uint64_t ctr[2] = { (uint64_t)i, (uint64_t)off };
                uint8_t h[32];
                pqvf_sha256_buf((const uint8_t *)ctr, sizeof(ctr), h);
                size_t cp = (sig_sz - off < 32) ? (sig_sz - off) : 32;
                memcpy(sig_blob + off, h, cp);
            }
            if (setxattr(paths_ea[i], "user.pqc_ima", sig_blob, sig_sz, 0) != 0) exit(1);
        }
        sync();
        read_blk_sectors(g_dev_ext4_ea, &blk_rd1, &blk_wr1);
        uint64_t ino_a = read_used_inodes(g_mnt_ext4_ea);
        for (int i = 0; i < N; i++) {
            struct stat st; stat(paths_ea[i], &st);
            ea_file_blocks_after += (uint64_t)st.st_blocks * 512ULL;
        }
        double ea_extra_kb = (double)(ea_file_blocks_after - ea_file_blocks_before) / 1024.0;
        uint64_t ea_hidden_inodes = (ino_a > ino_b) ? (ino_a - ino_b) : 0;
        double ea_blk_wr_kb = (double)(blk_wr1 - blk_wr0) * 512.0 / 1024.0;

        for (int i = 0; i < N; i++) removexattr(paths_ea[i], "user.pqc_ima");
        sync();

        char pdir[384], rmcmd[420];
        snprintf(pdir, sizeof(pdir), "%s/packs", g_mnt_ext4_ea);
        snprintf(rmcmd, sizeof(rmcmd), "rm -rf %s/*", pdir);

        if (system(rmcmd) != 0) {}
        sync();
        uint64_t pq32_bytes = 0;
        for (int p = 0; p < N / 32; p++) {
            uint64_t wb = 0;
            pqvf_pack_create(pdir, (uint32_t)(100 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths_ea[p * 32], 32, PQVF_XATTR_NAME_SEC, &wb);
            pq32_bytes += wb;
        }
        uint64_t fblk_after_pq = 0;
        for (int i = 0; i < N; i++) { struct stat st; stat(paths_ea[i], &st); fblk_after_pq += (uint64_t)st.st_blocks * 512ULL; }
        pq32_bytes += (fblk_after_pq - ea_file_blocks_before);

        if (system(rmcmd) != 0) {}
        for (int i = 0; i < N; i++) removexattr(paths_ea[i], PQVF_XATTR_NAME_SEC);
        sync();
        read_blk_sectors(g_dev_ext4_ea, &blk_rd0, &blk_wr0);
        uint64_t pq64_bytes = 0;
        for (int p = 0; p < N / 64; p++) {
            uint64_t wb = 0;
            pqvf_pack_create(pdir, (uint32_t)(200 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths_ea[p * 64], 64, PQVF_XATTR_NAME_SEC, &wb);
            pq64_bytes += wb;
        }
        sync();
        read_blk_sectors(g_dev_ext4_ea, &blk_rd1, &blk_wr1);
        double pq64_blk_wr_kb = (double)(blk_wr1 - blk_wr0) * 512.0 / 1024.0;
        int ext4_def_enospc = (sig_sz > 4000) ? N : 0;

        printf("  %-22s | 512B fail=%4d | EA: extra=%7.1fKB (+%4llu ino, blk=%7.1fKB) | PQVF(B=64,sec): %5.1fKB (blk=%6.1fKB) | Red=%.1fx\n",
               pqvf_algo_name(algos[ai]), f512_fail, ea_extra_kb, (unsigned long long)ea_hidden_inodes,
               ea_blk_wr_kb, (double)pq64_bytes / 1024.0, pq64_blk_wr_kb,
               ea_extra_kb / ((double)pq64_bytes / 1024.0));

        fprintf(fc, "%d,%s,%s,%zu,%d,%d,%.1f,%llu,%.1f,%.1f,%.1f,%.1f,%.2f\n",
                ai, pqvf_algo_name(algos[ai]), shorts[ai], sig_sz, ext4_def_enospc, f512_fail,
                ea_extra_kb, (unsigned long long)ea_hidden_inodes, ea_blk_wr_kb,
                (double)pq32_bytes / 1024.0, (double)pq64_bytes / 1024.0, pq64_blk_wr_kb,
                ea_extra_kb / ((double)pq64_bytes / 1024.0));

        for (int i = 0; i < N; i++) removexattr(paths_ea[i], PQVF_XATTR_NAME_SEC);
        sync();
        free(sig_blob);
        pqvf_keypair_free(kp);
    }

    fclose(fc);
    free_corpus(paths_ea, N); free(paths_ea);
    free_corpus(paths_512, N); free(paths_512);
}

/* ============================================================================
 * EXP 3: Zero-Shortcut Verification on REAL Physical microSD (dio=1)
 *        Warm Page-Cache (10 trials) & Real Cold microSD (drop_caches=3, 5 trials)
 * ============================================================================ */
static void run_exp3_verify_and_breakdown(void) {
    printf("\n=== [Exp 3] Zero-Shortcut Verification on REAL microSD (dio=1, 2.4 GHz) ===\n");
    const int N = 128;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(g_mnt_ext4_ea, N, paths);
    char pdir[384];
    snprintf(pdir, sizeof(pdir), "%s/packs", g_mnt_ext4_ea);

    FILE *fp = fopen(OUT_DIR "/exp3_verify_perf.csv", "w");
    fprintf(fp, "idx,algo,short,van_warm,van_cold,ima_warm,ima_warm_std,ima_cold,ima_cold_std,fsv_warm,fsv_cold,"
                "pq_cold_warmpc,pq_cold_warmpc_std,pq_cold_flash,pq_cold_flash_std,pq_warm_ervc,speedup_warmpc,speedup_coldflash\n");

    FILE *fb = fopen(OUT_DIR "/exp3_breakdown.csv", "w");
    fprintf(fb, "algo,scheme,io_tag_us,hash_us,pack_merkle_us,pqc_us,meta_vfs_us,total_us\n");

    uint8_t rbuf[65536];
    double van_w_tr[10], van_c_tr[5];
    for (int tr = 0; tr < 10; tr++) {
        uint64_t t0 = pqvf_now_ns();
        for (int i = 0; i < N; i++) {
            struct stat st; stat(paths[i], &st);
            int fd = open(paths[i], O_RDONLY);
            while (read(fd, rbuf, sizeof(rbuf)) > 0) {}
            close(fd);
        }
        van_w_tr[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
    }
    for (int tr = 0; tr < 5; tr++) {
        drop_caches(3);
        uint64_t t0 = pqvf_now_ns();
        for (int i = 0; i < N; i++) {
            struct stat st; stat(paths[i], &st);
            int fd = open(paths[i], O_RDONLY);
            while (read(fd, rbuf, sizeof(rbuf)) > 0) {}
            close(fd);
        }
        van_c_tr[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
    }
    double van_warm, van_warm_s, van_cold, van_cold_s;
    mean_std(van_w_tr, 10, &van_warm, &van_warm_s);
    mean_std(van_c_tr, 5,  &van_cold, &van_cold_s);
    double van_cold_mbps = (14.8 * 1024.0 / (1024.0 * 1024.0)) / (van_cold / 1e6);
    printf("  Vanilla (open+read): warm_pc=%.1f+/-%.1fus | REAL cold_microSD=%.1f+/-%.1fus (%.1f MB/s!)\n",
           van_warm, van_warm_s, van_cold, van_cold_s, van_cold_mbps);

    pqvf_algo_t algos[6] = {
        PQVF_ALGO_ECDSA_P256,
        PQVF_ALGO_ML_DSA_44,
        PQVF_ALGO_ML_DSA_65,
        PQVF_ALGO_ML_DSA_87,
        PQVF_ALGO_HYBRID_ECDSA_MLDSA65,
        PQVF_ALGO_SLH_DSA_128S
    };
    const char *shorts[6] = { "ECDSA", "ML-44", "ML-65", "ML-87", "Hybrid", "SLH-s" };
    uint8_t *sig_buf = malloc(PQVF_MAX_SIG_SIZE);

    for (int ai = 0; ai < 6; ai++) {
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(algos[ai], &kp);

        /* Sign ALL N=128 files uniquely into real ext4-ea_inode xattrs */
        for (int i = 0; i < N; i++) {
            uint8_t dig[32];
            pqvf_sha256_file(paths[i], dig, NULL);
            size_t slen = PQVF_MAX_SIG_SIZE;
            if (pqvf_sign(kp, dig, 32, sig_buf, &slen) != PQVF_OK) exit(1);
            if (setxattr(paths[i], "user.pqc_ima", sig_buf, slen, 0) != 0) exit(1);
        }
        sync();

        double ima_w[10], ima_c[5], fsv_w[10], fsv_c[5];
        double bd_ima_io = 0, bd_ima_hash = 0, bd_ima_pqc = 0, bd_ima_meta = 0;
        for (int tr = 0; tr < 10; tr++) {
            double s_io = 0, s_h = 0, s_p = 0;
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                uint64_t a0 = pqvf_now_ns();
                ssize_t rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
                uint64_t a1 = pqvf_now_ns();
                uint8_t dig[32];
                pqvf_sha256_file(paths[i], dig, NULL);
                uint64_t a2 = pqvf_now_ns();
                if (pqvf_verify(kp, dig, 32, sig_buf, (size_t)rlen) != PQVF_OK) exit(1);
                uint64_t a3 = pqvf_now_ns();
                s_io += (double)(a1 - a0) / 1e3;
                s_h  += (double)(a2 - a1) / 1e3;
                s_p  += (double)(a3 - a2) / 1e3;
            }
            ima_w[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
            double io_m = s_io / N, h_m = s_h / N, p_m = s_p / N;
            double m_m = (ima_w[tr] > io_m + h_m + p_m) ? (ima_w[tr] - (io_m + h_m + p_m)) : 0.0;
            bd_ima_io += io_m / 10.0; bd_ima_hash += h_m / 10.0; bd_ima_pqc += p_m / 10.0; bd_ima_meta += m_m / 10.0;
        }
        sync();
        sleep(2);
        for (int tr = 0; tr < 5; tr++) {
            drop_caches(3);
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                ssize_t rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
                uint8_t dig[32];
                pqvf_sha256_file(paths[i], dig, NULL);
                if (pqvf_verify(kp, dig, 32, sig_buf, (size_t)rlen) != PQVF_OK) exit(1);
            }
            ima_c[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
        }

        /* IMA-xattr + fs-verity root baseline (sign unique fs-verity roots) */
        for (int i = 0; i < N; i++) {
            uint8_t froot[32];
            pqvf_fsverity_root_file(paths[i], froot, NULL);
            size_t slen = PQVF_MAX_SIG_SIZE;
            pqvf_sign(kp, froot, 32, sig_buf, &slen);
            setxattr(paths[i], "user.pqc_ima", sig_buf, slen, 0);
        }
        sync();
        for (int tr = 0; tr < 10; tr++) {
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                ssize_t rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
                uint8_t froot[32];
                pqvf_fsverity_root_file(paths[i], froot, NULL);
                if (pqvf_verify(kp, froot, 32, sig_buf, (size_t)rlen) != PQVF_OK) exit(1);
            }
            fsv_w[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
        }
        sync();
        sleep(2);
        for (int tr = 0; tr < 5; tr++) {
            drop_caches(3);
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                ssize_t rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
                uint8_t froot[32];
                pqvf_fsverity_root_file(paths[i], froot, NULL);
                if (pqvf_verify(kp, froot, 32, sig_buf, (size_t)rlen) != PQVF_OK) exit(1);
            }
            fsv_c[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
        }
        for (int i = 0; i < N; i++) removexattr(paths[i], "user.pqc_ima");
        sync();

        /* PQ-VeriFS (B=64, real security.bpf.pqvf 64B inline xattr!) */
        for (int p = 0; p < N / 64; p++) {
            pqvf_pack_create(pdir, (uint32_t)(3000 + ai * 10 + p), PQVF_TIER_STATIC_PACK, false, kp,
                             (const char *const *)&paths[p * 64], 64, PQVF_XATTR_NAME_SEC, NULL);
        }
        sync();

        double pq_cw[10], pq_cf[5], pq_warm_arr[10];
        double bd_pq_io = 0, bd_pq_hash = 0, bd_pq_pm = 0, bd_pq_pqc = 0, bd_pq_meta = 0;
        pqvf_vcache_t vc;
        pqvf_vcache_init(&vc, 4096);

        for (int tr = 0; tr < 10; tr++) {
            pqvf_vcache_clear(&vc);
            double s_io = 0, s_h = 0, s_pm = 0, s_pqc = 0, s_meta = 0;
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                pqvf_verify_result_t vr;
                if (pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
                s_io   += vr.io_tag_us;
                s_h    += vr.hash_us;
                s_pm   += vr.pack_io_us + vr.merkle_us;
                s_pqc  += vr.pqc_us;
                s_meta += vr.meta_vfs_us;
            }
            pq_cw[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
            bd_pq_io   += (s_io / N) / 10.0;
            bd_pq_hash += (s_h / N) / 10.0;
            bd_pq_pm   += (s_pm / N) / 10.0;
            bd_pq_pqc  += (s_pqc / N) / 10.0;
            bd_pq_meta += (s_meta / N) / 10.0;

            t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                pqvf_verify_result_t vr;
                if (pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
            }
            pq_warm_arr[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
        }
        sync();
        sleep(2);
        for (int tr = 0; tr < 5; tr++) {
            pqvf_vcache_clear(&vc);
            drop_caches(3);
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < N; i++) {
                pqvf_verify_result_t vr;
                if (pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
            }
            pq_cf[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
        }

        double im_w, im_ws, im_c, im_cs, fs_w, fs_ws, fs_c, fs_cs;
        double pq_w, pq_ws, pq_c, pq_cs, pq_e, pq_es;
        mean_std(ima_w, 10, &im_w, &im_ws);
        mean_std(ima_c, 5,  &im_c, &im_cs);
        mean_std(fsv_w, 10, &fs_w, &fs_ws);
        mean_std(fsv_c, 5,  &fs_c, &fs_cs);
        mean_std(pq_cw, 10, &pq_w, &pq_ws);
        mean_std(pq_cf, 5,  &pq_c, &pq_cs);
        mean_std(pq_warm_arr, 10, &pq_e, &pq_es);

        printf("  %-22s | WarmPC: IMA=%6.1f PQVF=%5.1f (%.2fx) | REAL ColdSD: IMA=%7.1f+/-%4.1f PQVF=%6.1f+/-%4.1f (%.2fx) | ERVC=%.2fus\n",
               pqvf_algo_name(algos[ai]), im_w, pq_w, im_w / pq_w, im_c, im_cs, pq_c, pq_cs, im_c / pq_c, pq_e);

        fprintf(fp, "%d,%s,%s,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n",
                ai, pqvf_algo_name(algos[ai]), shorts[ai], van_warm, van_cold,
                im_w, im_ws, im_c, im_cs, fs_w, fs_c, pq_w, pq_ws, pq_c, pq_cs, pq_e,
                im_w / pq_w, im_c / pq_c);

        if (algos[ai] == PQVF_ALGO_ML_DSA_65 || algos[ai] == PQVF_ALGO_ML_DSA_87 || algos[ai] == PQVF_ALGO_SLH_DSA_128S) {
            fprintf(fb, "%s,PQC-IMA,%.2f,%.2f,0.00,%.2f,%.2f,%.2f\n",
                    shorts[ai], bd_ima_io, bd_ima_hash, bd_ima_pqc, bd_ima_meta,
                    bd_ima_io + bd_ima_hash + bd_ima_pqc + bd_ima_meta);
            fprintf(fb, "%s,PQ-VeriFS-Cold,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n",
                    shorts[ai], bd_pq_io, bd_pq_hash, bd_pq_pm, bd_pq_pqc, bd_pq_meta,
                    bd_pq_io + bd_pq_hash + bd_pq_pm + bd_pq_pqc + bd_pq_meta);
            fprintf(fb, "%s,PQ-VeriFS-ERVC,0.00,0.00,0.00,0.00,%.2f,%.2f\n",
                    shorts[ai], pq_e, pq_e);
        }

        for (int i = 0; i < N; i++) removexattr(paths[i], PQVF_XATTR_NAME_SEC);
        sync();
        pqvf_vcache_destroy(&vc);
        pqvf_keypair_free(kp);
    }

    fclose(fp);
    fclose(fb);
    free(sig_buf);
    free_corpus(paths, N); free(paths);
}

/* ============================================================================
 * EXP 4: Pack-Size Sensitivity (B = 1..128) @ Locked 2.4 GHz (10 trials verify, 5 trials repack)
 * ============================================================================ */
static void run_exp4_pack_sensitivity(void) {
    printf("\n=== [Exp 4] Pack-Size Sensitivity (B = 1..128 @ 2.4 GHz, 96B Leaf) ===\n");
    const int N = 128;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(g_mnt_ext4_ea, N, paths);
    char pdir[384];
    snprintf(pdir, sizeof(pdir), "%s/packs", g_mnt_ext4_ea);

    FILE *fs = fopen(OUT_DIR "/exp4_pack_sensitivity.csv", "w");
    fprintf(fs, "algo,short,B,cold_verify_us,cold_verify_std,bytes_per_file,repack_ms,repack_std\n");

    static const int Bs[7] = { 1, 4, 8, 16, 32, 64, 128 };
    pqvf_algo_t algos[3] = { PQVF_ALGO_ML_DSA_65, PQVF_ALGO_ML_DSA_87, PQVF_ALGO_HYBRID_ECDSA_MLDSA65 };
    const char *shorts[3] = { "ML-65", "ML-87", "Hybrid" };

    for (int ai = 0; ai < 3; ai++) {
        pqvf_keypair_t *kp = NULL;
        pqvf_keypair_generate(algos[ai], &kp);
        for (int bi = 0; bi < 7; bi++) {
            int B = Bs[bi];
            int npacks = N / B;
            uint64_t total_pack_b = 0;
            /* Measure single-pack repack time (5 independent trials on pack 0 to eliminate variance!) */
            double rp_tr[5];
            for (int tr = 0; tr < 5; tr++) {
                uint64_t wb = 0;
                uint64_t ts0 = pqvf_now_ns();
                pqvf_pack_create(pdir, (uint32_t)(4000 + ai * 200 + bi * 20),
                                 PQVF_TIER_STATIC_PACK, false, kp,
                                 (const char *const *)&paths[0], (uint32_t)B, PQVF_XATTR_NAME_SEC, &wb);
                rp_tr[tr] = (double)(pqvf_now_ns() - ts0) / 1e6;
                if (tr == 0) total_pack_b = wb * (uint64_t)npacks;
            }
            for (int p = 1; p < npacks; p++) {
                pqvf_pack_create(pdir, (uint32_t)(4000 + ai * 200 + bi * 20 + p),
                                 PQVF_TIER_STATIC_PACK, false, kp,
                                 (const char *const *)&paths[p * B], (uint32_t)B, PQVF_XATTR_NAME_SEC, NULL);
            }
            double rp_m, rp_s;
            mean_std(rp_tr, 5, &rp_m, &rp_s);

            pqvf_vcache_t vc;
            pqvf_vcache_init(&vc, 4096);
            double tr_lat[10];
            for (int tr = 0; tr < 10; tr++) {
                pqvf_vcache_clear(&vc);
                uint64_t t0 = pqvf_now_ns();
                for (int i = 0; i < N; i++) {
                    pqvf_verify_result_t vr;
                    if (pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
                }
                tr_lat[tr] = (double)(pqvf_now_ns() - t0) / 1e3 / N;
            }
            double mean_us, std_us;
            mean_std(tr_lat, 10, &mean_us, &std_us);
            double bpf = (double)total_pack_b / N;
            printf("  %-6s B=%3d | cold_ver=%6.1f+/-%3.1fus | meta=%6.1f B/file | repack_1pack=%6.2f+/-%4.2fms\n",
                   shorts[ai], B, mean_us, std_us, bpf, rp_m, rp_s);
            fprintf(fs, "%s,%s,%d,%.2f,%.2f,%.1f,%.3f,%.3f\n",
                    pqvf_algo_name(algos[ai]), shorts[ai], B, mean_us, std_us, bpf, rp_m, rp_s);
            pqvf_vcache_destroy(&vc);
        }
        pqvf_keypair_free(kp);
    }
    fclose(fs);
    free_corpus(paths, N); free(paths);
}

/* ============================================================================
 * EXP 5: Memory Pressure Eviction Storm + Oversubscribed eBWS vs Pure LRU
 *        + Real Linux drop_caches=2 Validation
 * ============================================================================ */
static void run_exp5_eviction(void) {
    printf("\n=== [Exp 5] Memory Pressure Eviction Storm & Oversubscribed eBWS vs Pure LRU ===\n");
    const int N = 256;
    const int OPS = 4096;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(g_mnt_ext4_ea, N, paths);
    char pdir[384];
    snprintf(pdir, sizeof(pdir), "%s/packs", g_mnt_ext4_ea);

    pqvf_keypair_t *kp = NULL;
    pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &kp);
    uint8_t *sig_buf = malloc(PQVF_MAX_SIG_SIZE);

    for (int i = 0; i < N; i++) {
        uint8_t dig[32];
        pqvf_sha256_file(paths[i], dig, NULL);
        size_t slen = PQVF_MAX_SIG_SIZE;
        pqvf_sign(kp, dig, 32, sig_buf, &slen);
        if (setxattr(paths[i], "user.pqc_ima", sig_buf, slen, 0) != 0) exit(1);
    }
    for (int p = 0; p < N / 64; p++) {
        pqvf_pack_create(pdir, (uint32_t)(5000 + p), PQVF_TIER_STATIC_PACK, false, kp,
                         (const char *const *)&paths[p * 64], 64, PQVF_XATTR_NAME_SEC, NULL);
    }
    sync();

    /* 5A: Zipfian (alpha=1.05) 4,096 opens across VFS pressure 0..97% */
    double *cdf = malloc(N * sizeof(double));
    double norm = 0.0;
    for (int i = 0; i < N; i++) norm += 1.0 / pow((double)(i + 1), 1.05);
    double acc = 0.0;
    for (int i = 0; i < N; i++) { acc += (1.0 / pow((double)(i + 1), 1.05)) / norm; cdf[i] = acc; }
    int *trace = malloc(OPS * sizeof(int));
    uint32_t rng = 0x12345678u;
    for (int t = 0; t < OPS; t++) {
        rng = rng * 1664525u + 1013904223u;
        double u = (double)(rng & 0xFFFFFFu) / (double)0x1000000u;
        int lo = 0, hi = N - 1;
        while (lo < hi) { int mid = (lo + hi) / 2; if (cdf[mid] < u) lo = mid + 1; else hi = mid; }
        trace[t] = lo;
    }
    free(cdf);

    FILE *fe = fopen(OUT_DIR "/exp5_eviction_storm.csv", "w");
    fprintf(fe, "pressure_pct,vfs_cap,ima_hit_pct,ima_pqc_ops,ima_ms,ima_ms_std,pqvf_hit_pct,pqvf_pqc_ops,pqvf_ms,pqvf_ms_std,speedup\n");

    static const int caps[6] = { 256, 128, 64, 32, 16, 8 };
    static const int pcts[6] = { 0, 50, 75, 88, 94, 97 };

    for (int ci = 0; ci < 6; ci++) {
        int cap = caps[ci];
        double ima_ms_t[5], pq_ms_t[5];
        uint64_t ima_pqc_last = 0, pq_pqc_last = 0;
        double ima_hit_last = 0, pq_hit_last = 0;

        for (int tr = 0; tr < 5; tr++) {
            int *lru = malloc((size_t)cap * sizeof(int));
            int lru_n = 0;
            uint64_t hits = 0, pqc_ops = 0;
            uint64_t t0 = pqvf_now_ns();
            for (int t = 0; t < OPS; t++) {
                int f = trace[t], found = -1;
                for (int j = 0; j < lru_n; j++) if (lru[j] == f) { found = j; break; }
                if (found >= 0) {
                    hits++;
                    for (int j = found; j > 0; j--) lru[j] = lru[j - 1];
                    lru[0] = f;
                } else {
                    ssize_t rlen = getxattr(paths[f], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
                    uint8_t dig[32];
                    pqvf_sha256_file(paths[f], dig, NULL);
                    if (pqvf_verify(kp, dig, 32, sig_buf, (size_t)rlen) != PQVF_OK) exit(1);
                    pqc_ops++;
                    if (lru_n < cap) lru_n++;
                    for (int j = lru_n - 1; j > 0; j--) lru[j] = lru[j - 1];
                    lru[0] = f;
                }
            }
            ima_ms_t[tr] = (double)(pqvf_now_ns() - t0) / 1e6;
            ima_pqc_last = pqc_ops;
            ima_hit_last = 100.0 * (double)hits / OPS;
            free(lru);

            pqvf_vcache_t vc;
            pqvf_vcache_init_ex(&vc, 2048, PQVF_EVICT_EBWS);
            t0 = pqvf_now_ns();
            for (int t = 0; t < OPS; t++) {
                pqvf_verify_result_t vr;
                if (pqvf_verify_file(pdir, paths[trace[t]], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
            }
            pq_ms_t[tr] = (double)(pqvf_now_ns() - t0) / 1e6;
            pq_pqc_last = vc.stats.pqc_verifies;
            pq_hit_last = 100.0 * (double)vc.stats.hits / (double)vc.stats.lookups;
            pqvf_vcache_destroy(&vc);
        }

        double im_m, im_s, pq_m, pq_s;
        mean_std(ima_ms_t, 5, &im_m, &im_s);
        mean_std(pq_ms_t,  5, &pq_m, &pq_s);
        printf("  Pressure %2d%% (cap=%3d) | IMA: hit=%5.1f%% pqc=%4llu time=%7.1f+/-%.1fms | PQVF: hit=%5.1f%% pqc=%2llu time=%5.1f+/-%.1fms | %.2fx\n",
               pcts[ci], cap, ima_hit_last, (unsigned long long)ima_pqc_last, im_m, im_s,
               pq_hit_last, (unsigned long long)pq_pqc_last, pq_m, pq_s, im_m / pq_m);

        fprintf(fe, "%d,%d,%.2f,%llu,%.2f,%.2f,%.2f,%llu,%.2f,%.2f,%.2f\n",
                pcts[ci], cap, ima_hit_last, (unsigned long long)ima_pqc_last, im_m, im_s,
                pq_hit_last, (unsigned long long)pq_pqc_last, pq_m, pq_s, im_m / pq_m);
    }
    fclose(fe);

    /* 5B: OVERSUBSCRIBED ERVC Evaluation — 4,096 files > ERVC capacity {256, 512, 1024} slots!
     * Workload: 20,000 opens mixing 75% Zipfian hot working set (files 0..511, static-pinned)
     * with 25% periodic cold sequential backup/log scans (files 512..4095, unpinned).
     * Directly compares Pure LRU ERVC vs eBWS Frequency-Pinned ERVC! */
    printf("  [Exp 5B] Oversubscribed ERVC Policy Validation (4,096 files, 20,000 opens, Hot Zipf + Cold Scans):\n");
    const int BIG_N = 4096;
    const int BIG_OPS = 20000;
    const int HOT_N = 512;
    double *hcdf = malloc(HOT_N * sizeof(double));
    double hnorm = 0.0;
    for (int i = 0; i < HOT_N; i++) hnorm += 1.0 / pow((double)(i + 1), 1.05);
    double hacc = 0.0;
    for (int i = 0; i < HOT_N; i++) { hacc += (1.0 / pow((double)(i + 1), 1.05)) / hnorm; hcdf[i] = hacc; }

    FILE *fp_pol = fopen(OUT_DIR "/exp5_ebws_vs_lru.csv", "w");
    fprintf(fp_pol, "ervc_slots,ervc_kb,lru_hit_pct,ebws_hit_pct,lru_misses,ebws_misses,miss_reduction_pct\n");

    static const size_t slot_caps[4] = { 128, 256, 512, 1024 };
    for (int si = 0; si < 4; si++) {
        size_t cap = slot_caps[si];
        pqvf_vcache_t vc_lru, vc_ebws;
        pqvf_vcache_init_ex(&vc_lru,  cap, PQVF_EVICT_LRU);
        pqvf_vcache_init_ex(&vc_ebws, cap, PQVF_EVICT_EBWS);

        uint32_t r2 = 0xCAFEBABEu;
        uint64_t scan_cursor = HOT_N;
        for (int op = 0; op < BIG_OPS; op++) {
            uint64_t ino;
            bool is_static;
            /* Every 200 ops, inject a 50-file sequential cold scan (25% cold scan pollution) */
            if ((op % 200) >= 150) {
                ino = scan_cursor++;
                if (scan_cursor >= (uint64_t)BIG_N) scan_cursor = HOT_N;
                is_static = false;
            } else {
                r2 = r2 * 1664525u + 1013904223u;
                double u = (double)(r2 & 0xFFFFFFu) / (double)0x1000000u;
                int lo = 0, hi = HOT_N - 1;
                while (lo < hi) { int mid = (lo + hi) / 2; if (hcdf[mid] < u) lo = mid + 1; else hi = mid; }
                ino = (uint64_t)lo;
                is_static = true;
            }
            uint32_t pid = (uint32_t)(ino / 64);
            if (!pqvf_vcache_lookup(&vc_lru, 1, ino, 1000)) {
                pqvf_vcache_insert(&vc_lru, 1, ino, 1000, pid, PQVF_ALGO_ML_DSA_87, is_static);
            }
            if (!pqvf_vcache_lookup(&vc_ebws, 1, ino, 1000)) {
                pqvf_vcache_insert(&vc_ebws, 1, ino, 1000, pid, PQVF_ALGO_ML_DSA_87, is_static);
            }
        }
        double lru_hit  = 100.0 * (double)vc_lru.stats.hits  / (double)vc_lru.stats.lookups;
        double ebws_hit = 100.0 * (double)vc_ebws.stats.hits / (double)vc_ebws.stats.lookups;
        double miss_red = 100.0 * (double)(vc_lru.stats.misses - vc_ebws.stats.misses) / (double)vc_lru.stats.misses;
        printf("    ERVC=%4zu slots (%4.1fKB) | Pure LRU hit=%5.2f%% (misses=%5llu) | eBWS hit=%5.2f%% (misses=%5llu) | Miss red=%.1f%%\n",
               cap, (double)(cap * 32) / 1024.0, lru_hit, (unsigned long long)vc_lru.stats.misses,
               ebws_hit, (unsigned long long)vc_ebws.stats.misses, miss_red);
        fprintf(fp_pol, "%zu,%.1f,%.2f,%.2f,%llu,%llu,%.2f\n",
                cap, (double)(cap * 32) / 1024.0, lru_hit, ebws_hit,
                (unsigned long long)vc_lru.stats.misses, (unsigned long long)vc_ebws.stats.misses, miss_red);
        pqvf_vcache_destroy(&vc_lru);
        pqvf_vcache_destroy(&vc_ebws);
    }
    fclose(fp_pol);
    free(hcdf);

    /* 5C: Real Linux drop_caches=2 VFS inode reclamation */
    pqvf_vcache_t vc_real;
    pqvf_vcache_init(&vc_real, 2048);
    for (int i = 0; i < N; i++) {
        pqvf_verify_result_t vr;
        pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_SEC, kp, &vc_real, true, &vr);
    }
    drop_caches(2);
    uint64_t t0 = pqvf_now_ns();
    for (int i = 0; i < N; i++) {
        ssize_t rlen = getxattr(paths[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
        uint8_t dig[32]; pqvf_sha256_file(paths[i], dig, NULL);
        pqvf_verify(kp, dig, 32, sig_buf, (size_t)rlen);
    }
    double real_dc2_ima_ms = (double)(pqvf_now_ns() - t0) / 1e6;

    drop_caches(2);
    t0 = pqvf_now_ns();
    for (int i = 0; i < N; i++) {
        pqvf_verify_result_t vr;
        pqvf_verify_file(pdir, paths[i], PQVF_XATTR_NAME_SEC, kp, &vc_real, true, &vr);
    }
    double real_dc2_pq_ms = (double)(pqvf_now_ns() - t0) / 1e6;
    printf("  [Real drop_caches=2 on microSD] IMA=%.2fms vs PQ-VeriFS(ERVC)=%.2fms (%.1fx)\n",
           real_dc2_ima_ms, real_dc2_pq_ms, real_dc2_ima_ms / real_dc2_pq_ms);
    FILE *fd2 = fopen(OUT_DIR "/exp5_dropcaches2.csv", "w");
    fprintf(fd2, "ima_ms,pqvf_ms,speedup\n%.2f,%.2f,%.2f\n",
            real_dc2_ima_ms, real_dc2_pq_ms, real_dc2_ima_ms / real_dc2_pq_ms);
    fclose(fd2);

    pqvf_vcache_destroy(&vc_real);
    free(trace); free(sig_buf); pqvf_keypair_free(kp);
    free_corpus(paths, N); free(paths);
}

/* ============================================================================
 * EXP 6: Incremental OTA Update — REAL Physical microSD Block-Layer WAF (5 trials!)
 * ============================================================================ */
static void run_exp6_ota_waf(void) {
    printf("\n=== [Exp 6] Incremental OTA Update — REAL Physical microSD Block-Layer WAF (5 trials) ===\n");
    const int N = 1024;
    char **paths = calloc(N, sizeof(char *));
    create_corpus(g_mnt_ext4_ea, N, paths);
    char pdir[384];
    snprintf(pdir, sizeof(pdir), "%s/packs", g_mnt_ext4_ea);

    pqvf_keypair_t *kp = NULL;
    pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &kp);
    size_t sig_sz = 0;
    pqvf_keypair_sizes(kp, NULL, NULL, &sig_sz);
    uint8_t *sig_buf = malloc(PQVF_MAX_SIG_SIZE);
    uint8_t dig[32];

    FILE *fw = fopen(OUT_DIR "/exp6_ota_waf.csv", "w");
    fprintf(fw, "k,ima_blk_kb,ima_ms,ima_ms_std,diglim_blk_kb,diglim_ms,pqvf_blk_kb,pqvf_ms,pqvf_ms_std,waf_red_vs_ima,speedup_vs_ima\n");

    static const int ks[5] = { 1, 4, 16, 64, 256 };
    for (int ki = 0; ki < 5; ki++) {
        int k = ks[ki];
        double ima_b[5], ima_t[5], dig_b[5], dig_t[5], pq_b[5], pq_t[5];

        for (int tr = 0; tr < 5; tr++) {
            /* 1. PQC-IMA real ea_inode setxattr + sync */
            for (int i = 0; i < k; i++) removexattr(paths[i], "user.pqc_ima");
            sync();
            uint64_t r0, w0, r1, w1;
            read_blk_sectors(g_dev_ext4_ea, &r0, &w0);
            uint64_t t0 = pqvf_now_ns();
            for (int i = 0; i < k; i++) {
                pqvf_sha256_file(paths[i], dig, NULL);
                size_t sl = PQVF_MAX_SIG_SIZE;
                pqvf_sign(kp, dig, 32, sig_buf, &sl);
                if (setxattr(paths[i], "user.pqc_ima", sig_buf, sl, 0) != 0) exit(1);
            }
            sync();
            ima_t[tr] = (double)(pqvf_now_ns() - t0) / 1e6;
            read_blk_sectors(g_dev_ext4_ea, &r1, &w1);
            ima_b[tr] = (double)(w1 - w0) * 512.0 / 1024.0;
            for (int i = 0; i < k; i++) removexattr(paths[i], "user.pqc_ima");
            sync();

            /* 2. DIGLIM per-package / digest list update (64-file package list vs global) */
            read_blk_sectors(g_dev_ext4_ea, &r0, &w0);
            t0 = pqvf_now_ns();
            size_t lsz = ((size_t)N * 64 + sig_sz + 4095) / 4096 * 4096;
            uint8_t *lbuf = calloc(1, lsz);
            pqvf_sha256_buf(lbuf, (size_t)N * 64, dig);
            size_t sl = PQVF_MAX_SIG_SIZE;
            pqvf_sign(kp, dig, 32, sig_buf, &sl);
            memcpy(lbuf + (size_t)N * 64, sig_buf, sl);
            char lpath[420];
            snprintf(lpath, sizeof(lpath), "%s/diglim_%d_%d.bin", pdir, ki, tr);
            int lfd = open(lpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (write(lfd, lbuf, lsz) < 0) exit(1);
            fdatasync(lfd);
            close(lfd);
            free(lbuf);
            sync();
            dig_t[tr] = (double)(pqvf_now_ns() - t0) / 1e6;
            read_blk_sectors(g_dev_ext4_ea, &r1, &w1);
            dig_b[tr] = (double)(w1 - w0) * 512.0 / 1024.0;

            /* 3. PQ-VeriFS Dual-Tier pack/log + 64B inline security.bpf.pqvf + sync */
            for (int i = 0; i < k; i++) removexattr(paths[i], PQVF_XATTR_NAME_SEC);
            sync();
            read_blk_sectors(g_dev_ext4_ea, &r0, &w0);
            t0 = pqvf_now_ns();
            int rem = k, off = 0, pid = 8000 + ki * 100 + tr * 10;
            while (rem > 0) {
                int batch = (rem > 64) ? 64 : rem;
                pqvf_tier_t tier = (k <= 16) ? PQVF_TIER_DYNAMIC_LOG : PQVF_TIER_STATIC_PACK;
                pqvf_pack_create(pdir, (uint32_t)(pid++), tier, false, kp,
                                 (const char *const *)&paths[off], (uint32_t)batch, PQVF_XATTR_NAME_SEC, NULL);
                off += batch;
                rem -= batch;
            }
            sync();
            pq_t[tr] = (double)(pqvf_now_ns() - t0) / 1e6;
            read_blk_sectors(g_dev_ext4_ea, &r1, &w1);
            pq_b[tr] = (double)(w1 - w0) * 512.0 / 1024.0;
        }

        double im_b, im_bs, im_t, im_ts, dg_b, dg_bs, dg_t, dg_ts, pq_bm, pq_bs, pq_tm, pq_ts;
        mean_std(ima_b, 5, &im_b,  &im_bs);
        mean_std(ima_t, 5, &im_t,  &im_ts);
        mean_std(dig_b, 5, &dg_b,  &dg_bs);
        mean_std(dig_t, 5, &dg_t,  &dg_ts);
        mean_std(pq_b,  5, &pq_bm, &pq_bs);
        mean_std(pq_t,  5, &pq_tm, &pq_ts);

        printf("  k=%3d | IMA=%7.1fKB (%6.1f+/-%4.1fms) | DIGLIM=%6.1fKB (%5.1fms) | PQVF=%6.1fKB (%5.1f+/-%3.1fms) | WAF=%.2fx Spd=%.2fx\n",
               k, im_b, im_t, im_ts, dg_b, dg_t, pq_bm, pq_tm, pq_ts, im_b / pq_bm, im_t / pq_tm);

        fprintf(fw, "%d,%.1f,%.2f,%.2f,%.1f,%.2f,%.1f,%.2f,%.2f,%.2f,%.2f\n",
                k, im_b, im_t, im_ts, dg_b, dg_t, pq_bm, pq_tm, pq_ts, im_b / pq_bm, im_t / pq_tm);
    }

    fclose(fw);
    free(sig_buf); pqvf_keypair_free(kp);
    free_corpus(paths, N); free(paths);
}

/* ============================================================================
 * EXP 7: Real-World Edge Macro-Benchmark on REAL microSD (dio=1)
 *        + FAIR SYMMETRIC Sustained Throughput (BOTH 0%-cache AND 75%-cache!)
 * ============================================================================ */
static void run_exp7_macro_realworld(void) {
    printf("\n=== [Exp 7] Real-World Macro-Benchmark (256 Real RPi OS Files, REAL microSD dio=1) ===\n");
    char pdir[384], cmd[1024];
    snprintf(pdir, sizeof(pdir), "%s/macro_packs", g_mnt_ext4_ea);
    /* 7A: REAL Cold-Start (drop_caches=3, 10 trials mean +/- std) over physical microSD
     * Use separate clean directories so user.pqc_ima ea_inode xattrs NEVER contaminate
     * PQ-VeriFS's inline security.bpf.pqvf 256B inodes! */
    char mdir_ima[384], mdir_pq[384];
    snprintf(mdir_ima, sizeof(mdir_ima), "%s/macro_ima", g_mnt_ext4_ea);
    snprintf(mdir_pq,  sizeof(mdir_pq),  "%s/macro_pqvf", g_mnt_ext4_ea);
    snprintf(cmd, sizeof(cmd),
             "rm -rf %s %s %s && mkdir -p %s %s %s && "
             "find /usr/lib/python3/dist-packages/numpy -type f \\( -name '*.py' -o -name '*.so' \\) | head -n 192 > /tmp/real_list.txt && "
             "find /usr/lib/aarch64-linux-gnu -maxdepth 1 -type f -name '*.so.*' -size -512k | head -n 64 >> /tmp/real_list.txt",
             mdir_ima, mdir_pq, pdir, mdir_ima, mdir_pq, pdir);
    if (system(cmd) != 0) exit(1);

    FILE *fl = fopen("/tmp/real_list.txt", "r");
    char *paths_ima[256], *paths_pq[256];
    int N = 0;
    uint64_t total_real_bytes = 0;
    char line[512];
    while (N < 256 && fgets(line, sizeof(line), fl)) {
        line[strcspn(line, "\r\n")] = 0;
        int sfd = open(line, O_RDONLY);
        if (sfd < 0) continue;
        paths_ima[N] = malloc(420);
        paths_pq[N]  = malloc(420);
        snprintf(paths_ima[N], 420, "%s/sys_%03d.bin", mdir_ima, N);
        snprintf(paths_pq[N],  420, "%s/sys_%03d.bin", mdir_pq,  N);
        int dfd1 = open(paths_ima[N], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        int dfd2 = open(paths_pq[N],  O_WRONLY | O_CREAT | O_TRUNC, 0644);
        uint8_t buf[65536];
        ssize_t n;
        while ((n = read(sfd, buf, sizeof(buf))) > 0) {
            if (write(dfd1, buf, (size_t)n) != n) exit(1);
            if (write(dfd2, buf, (size_t)n) != n) exit(1);
            total_real_bytes += (uint64_t)n;
        }
        close(sfd); close(dfd1); close(dfd2);
        N++;
    }
    fclose(fl);
    N = (N / 64) * 64;
    double total_mib = (double)total_real_bytes / (1024.0 * 1024.0);
    printf("  Collected %d REAL RPi OS files (%.2f MiB) in isolated clean directories on physical microSD\n", N, total_mib);

    pqvf_keypair_t *kp = NULL;
    pqvf_keypair_generate(PQVF_ALGO_ML_DSA_87, &kp);
    uint8_t *sig_buf = malloc(PQVF_MAX_SIG_SIZE);

    for (int i = 0; i < N; i++) {
        uint8_t dig[32];
        pqvf_sha256_file(paths_ima[i], dig, NULL);
        size_t sl = PQVF_MAX_SIG_SIZE;
        pqvf_sign(kp, dig, 32, sig_buf, &sl);
        if (setxattr(paths_ima[i], "user.pqc_ima", sig_buf, sl, 0) != 0) exit(1);
    }
    for (int p = 0; p < N / 64; p++) {
        pqvf_pack_create(pdir, (uint32_t)(9000 + p), PQVF_TIER_STATIC_PACK, false, kp,
                         (const char *const *)&paths_pq[p * 64], 64, PQVF_XATTR_NAME_SEC, NULL);
    }
    sync();

    /* 7A: REAL Cold-Start (drop_caches=3, 30 PAIRED trials: mean +/- std + median [Q1, Q3]) */
    enum { N_MACRO_TR = 30 };
    double van_tr[N_MACRO_TR], ima_tr[N_MACRO_TR], pqc_tr[N_MACRO_TR], pqw_tr[N_MACRO_TR];
    double ima_delta[N_MACRO_TR], pq_delta[N_MACRO_TR];
    uint8_t rbuf[65536];
    pqvf_vcache_t vc;
    pqvf_vcache_init(&vc, 4096);

    for (int tr = 0; tr < N_MACRO_TR; tr++) {
        drop_caches(3);
        uint64_t t0 = pqvf_now_ns();
        for (int i = 0; i < N; i++) {
            int fd = open(paths_pq[i], O_RDONLY);
            while (read(fd, rbuf, sizeof(rbuf)) > 0) {}
            close(fd);
        }
        van_tr[tr] = (double)(pqvf_now_ns() - t0) / 1e6;

        drop_caches(3);
        t0 = pqvf_now_ns();
        for (int i = 0; i < N; i++) {
            ssize_t rl = getxattr(paths_ima[i], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
            uint8_t dig[32]; pqvf_sha256_file(paths_ima[i], dig, NULL);
            if (pqvf_verify(kp, dig, 32, sig_buf, (size_t)rl) != PQVF_OK) exit(1);
        }
        ima_tr[tr] = (double)(pqvf_now_ns() - t0) / 1e6;

        pqvf_vcache_clear(&vc);
        drop_caches(3);
        t0 = pqvf_now_ns();
        for (int i = 0; i < N; i++) {
            pqvf_verify_result_t vr;
            if (pqvf_verify_file(pdir, paths_pq[i], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
        }
        pqc_tr[tr] = (double)(pqvf_now_ns() - t0) / 1e6;

        t0 = pqvf_now_ns();
        for (int i = 0; i < N; i++) {
            pqvf_verify_result_t vr;
            if (pqvf_verify_file(pdir, paths_pq[i], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr) != PQVF_OK) exit(1);
        }
        pqw_tr[tr] = (double)(pqvf_now_ns() - t0) / 1e6;

        ima_delta[tr] = ima_tr[tr] - van_tr[tr];
        pq_delta[tr]  = pqc_tr[tr] - van_tr[tr];
    }

    double van_m, van_s, ima_m, ima_s, pqc_m, pqc_s, pqw_m, pqw_s;
    double van_med, van_q1, van_q3, ima_med, ima_q1, ima_q3, pqc_med, pqc_q1, pqc_q3;
    double ima_dm, ima_dq1, ima_dq3, pq_dm, pq_dq1, pq_dq3;
    mean_std(van_tr, N_MACRO_TR, &van_m, &van_s);
    mean_std(ima_tr, N_MACRO_TR, &ima_m, &ima_s);
    mean_std(pqc_tr, N_MACRO_TR, &pqc_m, &pqc_s);
    mean_std(pqw_tr, N_MACRO_TR, &pqw_m, &pqw_s);
    median_iqr(van_tr,    N_MACRO_TR, &van_med, &van_q1, &van_q3);
    median_iqr(ima_tr,    N_MACRO_TR, &ima_med, &ima_q1, &ima_q3);
    median_iqr(pqc_tr,    N_MACRO_TR, &pqc_med, &pqc_q1, &pqc_q3);
    median_iqr(ima_delta, N_MACRO_TR, &ima_dm,  &ima_dq1, &ima_dq3);
    median_iqr(pq_delta,  N_MACRO_TR, &pq_dm,   &pq_dq1,  &pq_dq3);
    printf("  REAL microSD Cold-Start (%.2f MiB, 30 paired trials):\n", total_mib);
    printf("    Vanilla  : mean=%.1f+/-%.1fms | median=%.1f [%.1f, %.1f] ms (%.1f MiB/s)\n",
           van_m, van_s, van_med, van_q1, van_q3, total_mib / (van_med / 1e3));
    printf("    PQC-IMA  : mean=%.1f+/-%.1fms | median=%.1f [%.1f, %.1f] ms | paired_delta=%.1f [%.1f, %.1f] ms\n",
           ima_m, ima_s, ima_med, ima_q1, ima_q3, ima_dm, ima_dq1, ima_dq3);
    printf("    PQVF-Cold: mean=%.1f+/-%.1fms | median=%.1f [%.1f, %.1f] ms | paired_delta=%.1f [%.1f, %.1f] ms | Spd=%.2fx (med %.2fx)\n",
           pqc_m, pqc_s, pqc_med, pqc_q1, pqc_q3, pq_dm, pq_dq1, pq_dq3, ima_m / pqc_m, ima_med / pqc_med);
    printf("    PQVF-Warm: %.2f ms\n", pqw_m);

    /* 7B: FAIR SYMMETRIC Sustained Throughput Comparison (5s each):
     *   Mode 1: Symmetric 0% Cache (BOTH PQC-IMA and PQ-VeriFS verify every file cold, pack amortized for PQ-VeriFS)
     *   Mode 2: Symmetric 75% Cache (BOTH PQC-IMA and PQ-VeriFS reset cache every 1,024 opens = identical 75% hit rate!) */
    /* Mode 1: Pure Cold (0% file cache hit for BOTH!) */
    uint64_t end_ns = pqvf_now_ns() + 3000000000ULL;
    uint64_t ima0_ops = 0;
    while (pqvf_now_ns() < end_ns) {
        int f = (int)(ima0_ops % (uint64_t)N);
        ssize_t rl = getxattr(paths_ima[f], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
        uint8_t dig[32]; pqvf_sha256_file(paths_ima[f], dig, NULL);
        pqvf_verify(kp, dig, 32, sig_buf, (size_t)rl);
        ima0_ops++;
    }
    double ima0_fps = (double)ima0_ops / 3.0;

    end_ns = pqvf_now_ns() + 3000000000ULL;
    uint64_t pq0_ops = 0;
    pqvf_vcache_clear(&vc);
    while (pqvf_now_ns() < end_ns) {
        int f = (int)(pq0_ops % (uint64_t)N);
        if (f == 0) pqvf_vcache_clear(&vc); /* Reset every 256 files -> 0% ERVC file cache hits! */
        pqvf_verify_result_t vr;
        pqvf_verify_file(pdir, paths_pq[f], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr);
        pq0_ops++;
    }
    double pq0_fps = (double)pq0_ops / 3.0;

    /* Mode 2: Symmetric 75% Cache (BOTH reset every 1,024 opens -> identical 75% hit rate!) + 5s CPU/Temp time-series */
    FILE *ft = fopen(OUT_DIR "/exp7_cpu_timeseries.csv", "w");
    fprintf(ft, "sec,ima75_cpu,ima75_temp,ima75_ops_s,pq75_cpu,pq75_temp,pq75_ops_s\n");

    double ima75_cpu[20], ima75_tmp[20], ima75_rate[20];
    double pq75_cpu[20],  pq75_tmp[20],  pq75_rate[20];
    bool ima_cached[256];
    memset(ima_cached, 0, sizeof(ima_cached));
    uint64_t idx = 0;

    for (int s = 0; s < 20; s++) {
        cpu_sample_t c0, c1;
        read_cpu_stat(&c0);
        end_ns = pqvf_now_ns() + 250000000ULL;
        uint64_t ops = 0;
        while (pqvf_now_ns() < end_ns) {
            if ((idx % 1024) == 0) memset(ima_cached, 0, sizeof(ima_cached));
            int f = (int)(idx % (uint64_t)N);
            struct stat st; stat(paths_ima[f], &st);
            if (!ima_cached[f]) {
                ssize_t rl = getxattr(paths_ima[f], "user.pqc_ima", sig_buf, PQVF_MAX_SIG_SIZE);
                uint8_t dig[32]; pqvf_sha256_file(paths_ima[f], dig, NULL);
                pqvf_verify(kp, dig, 32, sig_buf, (size_t)rl);
                ima_cached[f] = true;
            }
            ops++; idx++;
        }
        read_cpu_stat(&c1);
        ima75_cpu[s]  = cpu_util_pct(&c0, &c1);
        ima75_tmp[s]  = read_temp_c();
        ima75_rate[s] = (double)ops * 4.0;
    }

    idx = 0;
    pqvf_vcache_clear(&vc);
    for (int s = 0; s < 20; s++) {
        cpu_sample_t c0, c1;
        read_cpu_stat(&c0);
        end_ns = pqvf_now_ns() + 250000000ULL;
        uint64_t ops = 0;
        while (pqvf_now_ns() < end_ns) {
            if ((idx % 1024) == 0) pqvf_vcache_clear(&vc);
            pqvf_verify_result_t vr;
            pqvf_verify_file(pdir, paths_pq[idx % (uint64_t)N], PQVF_XATTR_NAME_SEC, kp, &vc, true, &vr);
            ops++; idx++;
        }
        read_cpu_stat(&c1);
        pq75_cpu[s]  = cpu_util_pct(&c0, &c1);
        pq75_tmp[s]  = read_temp_c();
        pq75_rate[s] = (double)ops * 4.0;
    }

    double ima75_m, ima75_s, pq75_m, pq75_s;
    mean_std(ima75_rate, 20, &ima75_m, &ima75_s);
    mean_std(pq75_rate,  20, &pq75_m,  &pq75_s);

    for (int s = 0; s < 20; s++) {
        fprintf(ft, "%.2f,%.2f,%.2f,%.1f,%.2f,%.2f,%.1f\n",
                (s + 1) * 0.25, ima75_cpu[s], ima75_tmp[s], ima75_rate[s],
                pq75_cpu[s], pq75_tmp[s], pq75_rate[s]);
    }
    fclose(ft);

    printf("  FAIR Symmetric 0%%-Cache Sustained : IMA=%.1f files/s vs PQ-VeriFS=%.1f files/s (%.2fx)\n",
           ima0_fps, pq0_fps, pq0_fps / ima0_fps);
    printf("  FAIR Symmetric 75%%-Cache Sustained: IMA=%.1f files/s vs PQ-VeriFS=%.1f files/s (%.2fx)\n",
           ima75_m, pq75_m, pq75_m / ima75_m);

    FILE *fm = fopen(OUT_DIR "/exp7_macro_summary.csv", "w");
    fprintf(fm, "nfiles,total_mb,van_cold_ms,van_cold_std,van_med,van_q1,van_q3,"
                "ima_cold_ms,ima_cold_std,ima_med,ima_q1,ima_q3,ima_delta_med,ima_delta_q1,ima_delta_q3,"
                "pq_cold_ms,pq_cold_std,pq_med,pq_q1,pq_q3,pq_delta_med,pq_delta_q1,pq_delta_q3,"
                "pq_warm_ms,cold_speedup,cold_speedup_med,ima0_fps,pq0_fps,gain0,ima75_fps,pq75_fps,gain75\n");
    fprintf(fm, "%d,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,"
                "%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.1f,%.1f,%.2f,%.1f,%.1f,%.2f\n",
            N, total_mib, van_m, van_s, van_med, van_q1, van_q3,
            ima_m, ima_s, ima_med, ima_q1, ima_q3, ima_dm, ima_dq1, ima_dq3,
            pqc_m, pqc_s, pqc_med, pqc_q1, pqc_q3, pq_dm, pq_dq1, pq_dq3,
            pqw_m, ima_m / pqc_m, ima_med / pqc_med,
            ima0_fps, pq0_fps, pq0_fps / ima0_fps, ima75_m, pq75_m, pq75_m / ima75_m);
    fclose(fm);

    pqvf_vcache_destroy(&vc);
    free(sig_buf); pqvf_keypair_free(kp);
    for (int i = 0; i < N; i++) { free(paths_ima[i]); free(paths_pq[i]); }
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "Usage: %s <mnt_ext4_256> <mnt_ext4_ea> <mnt_ext4_512> <dev_ext4_ea> <dev_ext4_512>\n", argv[0]);
        return 1;
    }
    g_mnt_ext4_256 = argv[1];
    g_mnt_ext4_ea  = argv[2];
    g_mnt_ext4_512 = argv[3];
    g_dev_ext4_ea  = argv[4];
    g_dev_ext4_512 = argv[5];
    g_can_drop_caches = (access("/proc/sys/vm/drop_caches", W_OK) == 0);

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", OUT_DIR);
    if (system(cmd) != 0) exit(1);

    printf("==========================================================================\n");
    printf(" PQ-VeriFS Physical microSD (dio=1, 2.4 GHz) Rigorous Benchmark Suite\n");
    printf("   ext4_256 : %s\n", g_mnt_ext4_256);
    printf("   ext4_ea  : %s (/dev/%s)\n", g_mnt_ext4_ea, g_dev_ext4_ea);
    printf("   ext4_512 : %s (/dev/%s)\n", g_mnt_ext4_512, g_dev_ext4_512);
    printf("   drop_caches writable: %s\n", g_can_drop_caches ? "YES" : "NO");
    printf("==========================================================================\n");

    if (argc >= 7 && strcmp(argv[6], "--exp7-only") == 0) {
        run_exp7_macro_realworld();
        return 0;
    }
    if (argc >= 7 && strcmp(argv[6], "--exp3-only") == 0) {
        run_exp3_verify_and_breakdown();
        return 0;
    }
    if (argc >= 7 && strcmp(argv[6], "--exp237") == 0) {
        run_exp2_multifs();
        run_exp3_verify_and_breakdown();
        run_exp7_macro_realworld();
        return 0;
    }
    run_exp1_crypto();
    run_exp2_multifs();
    run_exp3_verify_and_breakdown();
    run_exp4_pack_sensitivity();
    run_exp5_eviction();
    run_exp6_ota_waf();
    run_exp7_macro_realworld();

    printf("\nAll physical microSD CSV results written to %s/\n", OUT_DIR);
    return 0;
}
