#include "pqverifs.h"

#include <stdlib.h>
#include <string.h>

/* Domain-separated SHA-256 Merkle tree (RFC 6962 style: 0x00 leaf, 0x01 internal) */
static pqvf_err_t hash_leaf(const pqvf_pack_entry_t *e, uint8_t out[PQVF_HASH_SIZE]) {
    uint8_t buf[1 + sizeof(pqvf_pack_entry_t)];
    buf[0] = 0x00u;
    memcpy(buf + 1, e, sizeof(*e));
    return pqvf_sha256_buf(buf, sizeof(buf), out);
}

static pqvf_err_t hash_node(const uint8_t left[PQVF_HASH_SIZE],
                            const uint8_t right[PQVF_HASH_SIZE],
                            uint8_t out[PQVF_HASH_SIZE]) {
    uint8_t buf[1 + 2 * PQVF_HASH_SIZE];
    buf[0] = 0x01u;
    memcpy(buf + 1, left, PQVF_HASH_SIZE);
    memcpy(buf + 1 + PQVF_HASH_SIZE, right, PQVF_HASH_SIZE);
    return pqvf_sha256_buf(buf, sizeof(buf), out);
}

pqvf_err_t pqvf_merkle_compute_root(const pqvf_pack_entry_t *entries, uint32_t num_entries,
                                    uint8_t root_out[PQVF_HASH_SIZE]) {
    if (!entries || num_entries == 0 || !root_out) return PQVF_ERR_INVALID_ARG;

    uint8_t *cur = malloc((size_t)num_entries * PQVF_HASH_SIZE);
    if (!cur) return PQVF_ERR_NO_MEM;

    for (uint32_t i = 0; i < num_entries; i++) {
        pqvf_err_t err = hash_leaf(&entries[i], cur + (size_t)i * PQVF_HASH_SIZE);
        if (err != PQVF_OK) { free(cur); return err; }
    }

    uint32_t n = num_entries;
    while (n > 1) {
        uint32_t next_n = (n + 1) / 2;
        uint8_t *next = malloc((size_t)next_n * PQVF_HASH_SIZE);
        if (!next) { free(cur); return PQVF_ERR_NO_MEM; }

        for (uint32_t i = 0; i < next_n; i++) {
            const uint8_t *l = cur + (size_t)(2 * i) * PQVF_HASH_SIZE;
            const uint8_t *r = (2 * i + 1 < n) ? (cur + (size_t)(2 * i + 1) * PQVF_HASH_SIZE) : l;
            pqvf_err_t err = hash_node(l, r, next + (size_t)i * PQVF_HASH_SIZE);
            if (err != PQVF_OK) { free(next); free(cur); return err; }
        }
        free(cur);
        cur = next;
        n = next_n;
    }

    memcpy(root_out, cur, PQVF_HASH_SIZE);
    free(cur);
    return PQVF_OK;
}

pqvf_err_t pqvf_merkle_verify_entry(const pqvf_pack_entry_t *entries, uint32_t num_entries,
                                    uint32_t idx, const uint8_t expected_root[PQVF_HASH_SIZE]) {
    if (!entries || idx >= num_entries || !expected_root) return PQVF_ERR_INVALID_ARG;
    uint8_t root[PQVF_HASH_SIZE];
    pqvf_err_t err = pqvf_merkle_compute_root(entries, num_entries, root);
    if (err != PQVF_OK) return err;
    return (memcmp(root, expected_root, PQVF_HASH_SIZE) == 0) ? PQVF_OK : PQVF_ERR_MERKLE_MISMATCH;
}
