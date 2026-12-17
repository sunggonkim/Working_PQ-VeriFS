#include "pqverifs.h"

#include <stdlib.h>
#include <string.h>

static size_t next_pow2(size_t v) {
    if (v < 64) return 64;
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    v |= v >> 32;
    return v + 1;
}

static inline uint64_t mix_key(uint32_t dev, uint64_t ino) {
    uint64_t x = ino ^ ((uint64_t)dev * 0x9E3779B97F4A7C15ULL);
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCDULL;
    x ^= x >> 33;
    x *= 0xC4CEB9FE1A85EC53ULL;
    x ^= x >> 33;
    return x;
}

pqvf_err_t pqvf_vcache_init_ex(pqvf_vcache_t *vc, size_t max_entries, pqvf_evict_policy_t policy) {
    if (!vc || max_entries == 0) return PQVF_ERR_INVALID_ARG;
    memset(vc, 0, sizeof(*vc));
    vc->capacity = next_pow2(max_entries);
    vc->policy   = policy;
    vc->entries  = calloc(vc->capacity, sizeof(pqvf_vcache_entry_t));
    if (!vc->entries) return PQVF_ERR_NO_MEM;

    vc->pack_cache_cap = 128;
    vc->pack_cache = calloc(vc->pack_cache_cap, sizeof(pqvf_pack_cache_slot_t));
    if (!vc->pack_cache) {
        free(vc->entries);
        vc->entries = NULL;
        return PQVF_ERR_NO_MEM;
    }

    vc->decay_interval = vc->capacity * 4;
    vc->current_epoch  = 1;
    vc->logical_clock  = 1;
    return PQVF_OK;
}

pqvf_err_t pqvf_vcache_init(pqvf_vcache_t *vc, size_t max_entries) {
    return pqvf_vcache_init_ex(vc, max_entries, PQVF_EVICT_EBWS);
}

void pqvf_vcache_destroy(pqvf_vcache_t *vc) {
    if (!vc) return;
    free(vc->entries);
    if (vc->pack_cache) {
        for (size_t i = 0; i < vc->pack_cache_cap; i++) {
            free(vc->pack_cache[i].entries);
        }
        free(vc->pack_cache);
    }
    memset(vc, 0, sizeof(*vc));
}

void pqvf_vcache_reset_stats(pqvf_vcache_t *vc) {
    if (!vc) return;
    memset(&vc->stats, 0, sizeof(vc->stats));
}

void pqvf_vcache_clear(pqvf_vcache_t *vc) {
    if (!vc || !vc->entries) return;
    memset(vc->entries, 0, vc->capacity * sizeof(pqvf_vcache_entry_t));
    vc->count = 0;
    if (vc->pack_cache) {
        for (size_t i = 0; i < vc->pack_cache_cap; i++) {
            free(vc->pack_cache[i].entries);
            vc->pack_cache[i].entries = NULL;
            vc->pack_cache[i].valid = false;
        }
        vc->pack_cache_next = 0;
    }
    vc->current_epoch++;
}

static void vcache_maybe_decay(pqvf_vcache_t *vc) {
    if (vc->policy != PQVF_EVICT_EBWS) return;
    vc->ops_since_decay++;
    if (vc->ops_since_decay < vc->decay_interval) return;
    vc->ops_since_decay = 0;
    for (size_t i = 0; i < vc->capacity; i++) {
        if (vc->entries[i].flags & PQVF_VCACHE_VALID) {
            vc->entries[i].score_or_ts >>= 1;
            if (vc->entries[i].score_or_ts == 0) vc->entries[i].score_or_ts = 1;
        }
    }
}

/* 8-way set-associative bucket gives strong working-set differentiation for eBWS vs LRU */
#define VCACHE_WAYS 8u

bool pqvf_vcache_lookup(pqvf_vcache_t *vc, uint32_t dev, uint64_t ino, uint64_t ver_tag) {
    if (!vc || !vc->entries) return false;
    vc->stats.lookups++;
    vc->logical_clock++;
    vcache_maybe_decay(vc);

    size_t mask = vc->capacity - 1;
    size_t base = (size_t)(mix_key(dev, ino) & mask) & ~(size_t)(VCACHE_WAYS - 1);

    for (size_t w = 0; w < VCACHE_WAYS; w++) {
        pqvf_vcache_entry_t *e = &vc->entries[base + w];
        if ((e->flags & PQVF_VCACHE_VALID) && e->dev == dev && e->ino == ino) {
            if (e->ver_tag == ver_tag) {
                if (vc->policy == PQVF_EVICT_EBWS) {
                    if (e->score_or_ts < 0xFFFFFFF0u) e->score_or_ts += 4u;
                } else {
                    e->score_or_ts = vc->logical_clock;
                }
                vc->stats.hits++;
                return true;
            } else {
                e->flags = 0;
                if (vc->count > 0) vc->count--;
                vc->stats.invalidations++;
                vc->stats.misses++;
                return false;
            }
        }
    }
    vc->stats.misses++;
    return false;
}

void pqvf_vcache_insert(pqvf_vcache_t *vc, uint32_t dev, uint64_t ino, uint64_t ver_tag,
                        uint32_t pack_id, pqvf_algo_t algo, bool pinned) {
    if (!vc || !vc->entries) return;
    vc->logical_clock++;

    size_t mask = vc->capacity - 1;
    size_t base = (size_t)(mix_key(dev, ino) & mask) & ~(size_t)(VCACHE_WAYS - 1);

    size_t empty_idx = (size_t)-1;
    size_t victim_idx = base;
    uint32_t min_metric = 0xFFFFFFFFu;

    for (size_t w = 0; w < VCACHE_WAYS; w++) {
        pqvf_vcache_entry_t *e = &vc->entries[base + w];
        if (!(e->flags & PQVF_VCACHE_VALID)) {
            if (empty_idx == (size_t)-1) empty_idx = base + w;
            continue;
        }
        if (e->dev == dev && e->ino == ino) {
            e->ver_tag = ver_tag;
            e->pack_id = pack_id;
            e->algo_id = (uint8_t)algo;
            e->epoch   = vc->current_epoch;
            if (pinned) e->flags |= PQVF_VCACHE_PINNED;
            if (vc->policy == PQVF_EVICT_EBWS) {
                if (e->score_or_ts < 0xFFFFFFF0u) e->score_or_ts += 2u;
            } else {
                e->score_or_ts = vc->logical_clock;
            }
            return;
        }
        uint32_t metric;
        if (vc->policy == PQVF_EVICT_EBWS) {
            metric = e->score_or_ts + ((e->flags & PQVF_VCACHE_PINNED) ? 16u : 0u);
        } else {
            metric = e->score_or_ts; /* Smallest logical_clock = least recently used */
        }
        if (metric < min_metric) {
            min_metric = metric;
            victim_idx = base + w;
        }
    }

    size_t dst = (empty_idx != (size_t)-1) ? empty_idx : victim_idx;
    if (empty_idx == (size_t)-1) {
        /* Under eBWS admission control, don't let cold 1-shot entries evict hot (score >= 16) working-set entries */
        if (vc->policy == PQVF_EVICT_EBWS && !pinned && min_metric >= 16u) {
            return;
        }
        vc->stats.evictions++;
    } else {
        vc->count++;
    }

    pqvf_vcache_entry_t *slot = &vc->entries[dst];
    slot->ino     = ino;
    slot->dev     = dev;
    slot->pack_id = pack_id;
    slot->ver_tag = ver_tag;
    slot->score_or_ts = (vc->policy == PQVF_EVICT_EBWS) ? (pinned ? 4u : 1u) : vc->logical_clock;
    slot->epoch   = vc->current_epoch;
    slot->flags   = PQVF_VCACHE_VALID | (pinned ? PQVF_VCACHE_PINNED : 0u);
    slot->algo_id = (uint8_t)algo;
    vc->stats.inserts++;
}

void pqvf_vcache_invalidate(pqvf_vcache_t *vc, uint32_t dev, uint64_t ino) {
    if (!vc || !vc->entries) return;
    size_t mask = vc->capacity - 1;
    size_t base = (size_t)(mix_key(dev, ino) & mask) & ~(size_t)(VCACHE_WAYS - 1);

    for (size_t w = 0; w < VCACHE_WAYS; w++) {
        pqvf_vcache_entry_t *e = &vc->entries[base + w];
        if ((e->flags & PQVF_VCACHE_VALID) && e->dev == dev && e->ino == ino) {
            e->flags = 0;
            if (vc->count > 0) vc->count--;
            vc->stats.invalidations++;
            return;
        }
    }
}

void pqvf_vcache_invalidate_pack(pqvf_vcache_t *vc, uint32_t pack_id) {
    if (!vc || !vc->entries) return;
    for (size_t i = 0; i < vc->capacity; i++) {
        if ((vc->entries[i].flags & PQVF_VCACHE_VALID) && vc->entries[i].pack_id == pack_id) {
            vc->entries[i].flags = 0;
            if (vc->count > 0) vc->count--;
            vc->stats.invalidations++;
        }
    }
    if (vc->pack_cache) {
        for (size_t i = 0; i < vc->pack_cache_cap; i++) {
            if (vc->pack_cache[i].valid && vc->pack_cache[i].pack_id == pack_id) {
                free(vc->pack_cache[i].entries);
                vc->pack_cache[i].entries = NULL;
                vc->pack_cache[i].valid = false;
            }
        }
    }
}

bool pqvf_vcache_is_pack_verified(const pqvf_vcache_t *vc, uint32_t pack_id) {
    if (!vc || !vc->pack_cache) return false;
    for (size_t i = 0; i < vc->pack_cache_cap; i++) {
        if (vc->pack_cache[i].valid && vc->pack_cache[i].pack_id == pack_id) return true;
    }
    return false;
}

const pqvf_pack_entry_t *pqvf_vcache_get_pack_entry(const pqvf_vcache_t *vc, uint32_t pack_id,
                                                    uint8_t tier, uint32_t entry_idx) {
    if (!vc || !vc->pack_cache) return NULL;
    for (size_t i = 0; i < vc->pack_cache_cap; i++) {
        const pqvf_pack_cache_slot_t *s = &vc->pack_cache[i];
        if (s->valid && s->pack_id == pack_id && s->tier == tier && entry_idx < s->num_entries) {
            return &s->entries[entry_idx];
        }
    }
    return NULL;
}

void pqvf_vcache_store_verified_pack(pqvf_vcache_t *vc, uint32_t pack_id, uint8_t tier,
                                     uint8_t algo_id, const pqvf_pack_entry_t *entries,
                                     uint32_t num_entries) {
    if (!vc || !vc->pack_cache || !entries || num_entries == 0) return;
    size_t dst = vc->pack_cache_cap;
    for (size_t i = 0; i < vc->pack_cache_cap; i++) {
        if (vc->pack_cache[i].valid && vc->pack_cache[i].pack_id == pack_id && vc->pack_cache[i].tier == tier) {
            dst = i;
            break;
        }
    }
    if (dst == vc->pack_cache_cap) {
        dst = vc->pack_cache_next % vc->pack_cache_cap;
        vc->pack_cache_next++;
    }
    pqvf_pack_cache_slot_t *s = &vc->pack_cache[dst];
    free(s->entries);
    s->entries = malloc((size_t)num_entries * sizeof(pqvf_pack_entry_t));
    if (!s->entries) {
        s->valid = false;
        return;
    }
    memcpy(s->entries, entries, (size_t)num_entries * sizeof(pqvf_pack_entry_t));
    s->pack_id = pack_id;
    s->tier = tier;
    s->algo_id = algo_id;
    s->num_entries = num_entries;
    s->valid = true;
}

size_t pqvf_vcache_memory_bytes(const pqvf_vcache_t *vc) {
    if (!vc) return 0;
    size_t tot = vc->capacity * sizeof(pqvf_vcache_entry_t);
    if (vc->pack_cache) {
        tot += vc->pack_cache_cap * sizeof(pqvf_pack_cache_slot_t);
        for (size_t i = 0; i < vc->pack_cache_cap; i++) {
            if (vc->pack_cache[i].valid)
                tot += (size_t)vc->pack_cache[i].num_entries * sizeof(pqvf_pack_entry_t);
        }
    }
    return tot;
}
