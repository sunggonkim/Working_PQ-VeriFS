#include "pqverifs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *prog) {
    fprintf(stderr,
            "PQ-VeriFS CLI — Post-Quantum File Integrity & Flash-Aligned Pack Manager\n"
            "Usage:\n"
            "  %s pack   <algo> <pack_dir> <pack_id> <static|dynamic> <file1> [file2 ...]\n"
            "  %s info   <file>\n"
            "Algorithms: ECDSA-P256, RSA-2048, ML-DSA-44, ML-DSA-65, ML-DSA-87,\n"
            "            SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f, Hybrid-ECDSA+ML-DSA-65\n",
            prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "info") == 0) {
        pqvf_inline_tag_t tag;
        pqvf_err_t err = pqvf_tag_read(argv[2], PQVF_XATTR_NAME_USER, &tag);
        if (err != PQVF_OK) {
            fprintf(stderr, "No valid PQ-VeriFS inline tag on %s (err=%d)\n", argv[2], err);
            return 1;
        }
        printf("File:       %s\n", argv[2]);
        printf("Tag Size:   %zu bytes (inline-pinned)\n", sizeof(tag));
        printf("Algorithm:  %s (%u)\n", pqvf_algo_name((pqvf_algo_t)tag.algo_id), tag.algo_id);
        printf("Tier:       %s\n", tag.tier == PQVF_TIER_STATIC_PACK ? "STATIC_PACK" : "DYNAMIC_LOG");
        printf("Pack ID:    %u (entry %u)\n", tag.pack_id, tag.entry_idx);
        printf("EVM Prefix: 0x%016llx\n", (unsigned long long)tag.evm_meta_prefix);
        printf("SHA-256:    ");
        for (int i = 0; i < 16; i++) printf("%02x", tag.digest[i]);
        printf("...\n");
        return 0;
    }

    if (strcmp(argv[1], "pack") == 0 && argc >= 7) {
        pqvf_algo_t algo;
        if (pqvf_algo_from_name(argv[2], &algo) != 0) {
            fprintf(stderr, "Unknown algorithm: %s\n", argv[2]);
            return 1;
        }
        const char *pack_dir = argv[3];
        uint32_t pack_id = (uint32_t)strtoul(argv[4], NULL, 10);
        pqvf_tier_t tier = (strcmp(argv[5], "dynamic") == 0) ? PQVF_TIER_DYNAMIC_LOG : PQVF_TIER_STATIC_PACK;

        pqvf_keypair_t *kp = NULL;
        if (pqvf_keypair_generate(algo, &kp) != PQVF_OK) {
            fprintf(stderr, "Keygen failed for %s\n", argv[2]);
            return 1;
        }

        uint64_t written = 0;
        uint32_t nfiles = (uint32_t)(argc - 6);
        pqvf_err_t err = pqvf_pack_create(pack_dir, pack_id, tier, false, kp,
                                          (const char *const *)&argv[6], nfiles,
                                          PQVF_XATTR_NAME_USER, &written);
        if (err != PQVF_OK) {
            fprintf(stderr, "Pack creation failed (err=%d)\n", err);
            pqvf_keypair_free(kp);
            return 1;
        }

        pqvf_vcache_t vc;
        pqvf_vcache_init(&vc, 4096);
        printf("Packed %u file(s) into pack %u (%s, %llu bytes aligned).\n",
               nfiles, pack_id, pqvf_algo_name(algo), (unsigned long long)written);

        for (uint32_t i = 0; i < nfiles; i++) {
            pqvf_verify_result_t vr;
            err = pqvf_verify_file(pack_dir, argv[6 + i], PQVF_XATTR_NAME_USER, kp, &vc, true, &vr);
            printf("  Verify [%u] %-30s : %s (pqc=%d, cache=%d, %.1f us)\n",
                   i, argv[6 + i], err == PQVF_OK ? "OK" : "FAIL",
                   vr.pqc_verified, vr.cache_hit, vr.elapsed_us);
        }

        pqvf_vcache_destroy(&vc);
        pqvf_keypair_free(kp);
        return 0;
    }

    usage(argv[0]);
    return 1;
}
