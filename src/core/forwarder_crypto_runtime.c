#include "../../inc/core/forwarder_crypto_runtime.h"
#include "../../inc/core/crypto_route.h"
#include "../../inc/crypto/crypto_layer2.h"

#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static struct packet_crypto_ctx shared_crypto_ctx;
static int shared_crypto_ready;

static struct frag_table profile_frag_l2[MAX_PROFILES][NE_CRYPTO_WORKERS];
static struct flow_table profile_flow_tables[MAX_PROFILES];
static int profile_flow_table_ready[MAX_PROFILES];
static int profile_flow_profile_id[MAX_PROFILES];

int fwd_crypto_profile_slot_for_id(int profile_id)
{
    for (int i = 0; i < MAX_PROFILES; i++) {
        if (profile_flow_table_ready[i] && profile_flow_profile_id[i] == profile_id)
            return i;
    }
    return -1;
}

static int profile_slot_alloc(int profile_id)
{
    int slot = fwd_crypto_profile_slot_for_id(profile_id);
    if (slot >= 0)
        return slot;
    for (int i = 0; i < MAX_PROFILES; i++) {
        if (!profile_flow_table_ready[i]) {
            profile_flow_profile_id[i] = profile_id;
            return i;
        }
    }
    return -1;
}

int fwd_crypto_ensure_profile_slots(struct app_config *cfg)
{
    if (!cfg)
        return -1;
    for (int pi = 0; pi < cfg->profile_count && pi < MAX_PROFILES; pi++) {
        int profile_id = cfg->profiles[pi].id;
        int slot = profile_slot_alloc(profile_id);
        if (slot < 0)
            return -1;
        if (!profile_flow_table_ready[slot]) {
            uint32_t windows[MAX_INTERFACES];
            memset(windows, 0, sizeof(windows));
            for (int wi = 0; wi < cfg->wan_count && wi < MAX_INTERFACES; wi++)
                windows[wi] = cfg->wans[wi].window_size;
            flow_table_init(&profile_flow_tables[slot], windows, cfg->wan_count);
            profile_flow_table_ready[slot] = 1;
            for (int w = 0; w < (int)NE_CRYPTO_WORKERS; w++)
                frag_table_init(&profile_frag_l2[slot][w]);
        }
    }
    return 0;
}

void fwd_crypto_sync_flow_table_windows(struct forwarder *fwd)
{
    if (!fwd || !fwd->cfg)
        return;

    for (int s = 0; s < MAX_PROFILES; s++) {
        const struct profile_config *p = NULL;
        struct flow_table *ft;

        if (!profile_flow_table_ready[s])
            continue;
        ft = &profile_flow_tables[s];
        for (int pi = 0; pi < fwd->cfg->profile_count; pi++) {
            if (fwd->cfg->profiles[pi].id == profile_flow_profile_id[s]) {
                p = &fwd->cfg->profiles[pi];
                break;
            }
        }
        if (!p)
            continue;
        for (int i = 0; i < p->wan_count; i++) {
            int wi = p->wan_indices[i];
            if (wi >= 0 && wi < MAX_INTERFACES)
                ft->wan_window_sizes[wi] = fwd->cfg->wans[wi].window_size;
        }
    }
}

void fwd_crypto_cleanup_stale_profile_slots(const struct app_config *cfg)
{
    if (!cfg)
        return;
    for (int s = 0; s < MAX_PROFILES; s++) {
        if (!profile_flow_table_ready[s])
            continue;
        int pid = profile_flow_profile_id[s];
        int still_active = 0;
        for (int pi = 0; pi < cfg->profile_count && pi < MAX_PROFILES; pi++) {
            if (cfg->profiles[pi].id == pid) {
                still_active = 1;
                break;
            }
        }
        if (still_active)
            continue;
        flow_table_cleanup(&profile_flow_tables[s]);
        profile_flow_table_ready[s] = 0;
        profile_flow_profile_id[s] = 0;
        memset(&profile_frag_l2[s], 0, sizeof(profile_frag_l2[s]));
    }
}

void fwd_crypto_maybe_expire_prev_grace(void)
{
}

void fwd_crypto_clear_grace(void)
{
}

void fwd_crypto_snapshot_active_to_prev(void)
{
}

int fwd_crypto_rebuild(struct app_config *cfg)
{
    shared_crypto_ready = 0;
    memset(&shared_crypto_ctx, 0, sizeof(shared_crypto_ctx));

    if (!cfg || !cfg->crypto_enabled)
        return 0;

    if (cfg->fake_ethertype_ipv4 == 0)
        cfg->fake_ethertype_ipv4 = (uint16_t)NE_L2_FAKE_ETHERTYPE;
    packet_crypto_set_fake_ethertype(cfg->fake_ethertype_ipv4);

    if (config_fill_fixed_aes256_key(cfg->crypto_key) != 0)
        return -1;
    if (packet_crypto_init(&shared_crypto_ctx, cfg->crypto_key) != 0)
        return -1;
    shared_crypto_ready = 1;
    fprintf(stderr, "[CRYPTO] shared AES-GCM-256 L2 context ready\n");
    return 0;
}

struct packet_crypto_ctx *fwd_crypto_shared_ctx(void)
{
    return shared_crypto_ready ? &shared_crypto_ctx : NULL;
}

int fwd_crypto_shared_ready(void)
{
    return shared_crypto_ready;
}

int fwd_crypto_flow_table_ready(int slot)
{
    return slot >= 0 && slot < MAX_PROFILES && profile_flow_table_ready[slot];
}

struct flow_table *fwd_crypto_flow_table(int slot)
{
    if (slot < 0 || slot >= MAX_PROFILES)
        return NULL;
    return &profile_flow_tables[slot];
}

#define FLOW_GC_BUCKETS_PER_TICK 256
static int profile_flow_gc_cursor[MAX_PROFILES];

void fwd_crypto_frag_gc_worker_tick(int worker_idx)
{
    struct timespec ts;
    uint64_t now_ns;

    if (worker_idx < 0 || worker_idx >= (int)NE_CRYPTO_WORKERS)
        return;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;

    for (int s = 0; s < MAX_PROFILES; s++) {
        if (!profile_flow_table_ready[s])
            continue;
        if (worker_idx == 0)
            flow_table_gc_slice(&profile_flow_tables[s], &profile_flow_gc_cursor[s],
                                FLOW_GC_BUCKETS_PER_TICK);
        frag_table_gc_at(&profile_frag_l2[s][worker_idx], now_ns);
    }
}

int fwd_crypto_has_l2_marker(const uint8_t *pkt, uint32_t pkt_len)
{
    uint16_t fake = packet_crypto_get_fake_ethertype_ipv4();
    uint16_t et;

    if (!shared_crypto_ready || !fake || !pkt ||
        pkt_len < ETH_HEADER_SIZE + CRYPTO_L2_CORE_ID_LEN)
        return 0;
    et = ((uint16_t)pkt[12] << 8) | pkt[13];
    return et == fake;
}

struct frag_table *fwd_crypto_frag_l2(int slot, int worker_idx)
{
    if (slot < 0 || slot >= MAX_PROFILES)
        return NULL;
    if (worker_idx < 0 || worker_idx >= (int)NE_CRYPTO_WORKERS)
        return NULL;
    return &profile_frag_l2[slot][worker_idx];
}

void fwd_crypto_reset_on_init(void)
{
    memset(profile_flow_table_ready, 0, sizeof(profile_flow_table_ready));
    memset(profile_flow_profile_id, 0, sizeof(profile_flow_profile_id));
}

void fwd_crypto_cleanup_all_profile_slots(void)
{
    for (int i = 0; i < MAX_PROFILES; i++) {
        if (!profile_flow_table_ready[i])
            continue;
        flow_table_cleanup(&profile_flow_tables[i]);
        profile_flow_table_ready[i] = 0;
        profile_flow_profile_id[i] = 0;
        memset(&profile_frag_l2[i], 0, sizeof(profile_frag_l2[i]));
    }
    if (shared_crypto_ready) {
        packet_crypto_cleanup(&shared_crypto_ctx);
        shared_crypto_ready = 0;
    }
}
