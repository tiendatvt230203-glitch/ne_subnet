#define _POSIX_C_SOURCE 199309L
#include "../../inc/core/fragment.h"
#include "../../inc/crypto/packet_crypto.h"
#include "../../inc/crypto/crypto_layer2.h"
#include "../../inc/core/config.h"
#include <string.h>
#include <stdlib.h>
#include <stdatomic.h>

static atomic_uint_fast32_t g_pkt_id_counter = 0;

uint16_t frag_next_pkt_id(void) {
    return (uint16_t)(atomic_fetch_add(&g_pkt_id_counter, 1) & 0xFFFF);
}

void frag_table_init(struct frag_table *ft) {
    memset(ft, 0, sizeof(*ft));
}

static uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

void frag_table_gc_at(struct frag_table *ft, uint64_t now)
{
    for (int i = 0; i < FRAG_TABLE_SIZE; i++) {
        if ((ft->entries[i].got_first || ft->entries[i].got_second) &&
            (now - ft->entries[i].timestamp_ns) > FRAG_TIMEOUT_NS)
            memset(&ft->entries[i], 0, sizeof(ft->entries[i]));
    }
}

static void frag_read_hdr(const uint8_t *buf, uint16_t *pkt_id, uint8_t *frag_index) {
    *pkt_id = ((uint16_t)buf[0] << 8) | buf[1];
    *frag_index = buf[2];
}

static int frag_require_ipv4(const uint8_t *pkt, uint32_t pkt_len, int *ip_hdr_len_out) {
    if (pkt_len < 14 + 20)
        return -1;
    if ((((uint16_t)pkt[12] << 8) | pkt[13]) != 0x0800)
        return -1;
    int ihl = (pkt[14] & 0x0F) * 4;
    if (ihl < 20 || pkt_len < (uint32_t)(14 + ihl))
        return -1;
    *ip_hdr_len_out = ihl;
    return 0;
}

static int transport_hdr_len(uint8_t proto, const uint8_t *payload, uint32_t len)
{
    if (proto == 6) {
        if (len < 20)
            return -1;
        int doff = ((payload[12] >> 4) & 0x0F) * 4;
        if (doff < 20 || (uint32_t)doff > len)
            return -1;
        return doff;
    }
    if (proto == 17) {
        if (len < 8)
            return -1;
        return 8;
    }
    return -1;
}

static void frag_prepare_entry(struct frag_entry *entry, uint16_t pkt_id, uint64_t now) {
    if (entry->pkt_id != pkt_id ||
        ((entry->got_first || entry->got_second) &&
         (now - entry->timestamp_ns) > FRAG_TIMEOUT_NS))
        memset(entry, 0, sizeof(*entry));
    entry->pkt_id = pkt_id;
    entry->timestamp_ns = now;
}

static int frag_store_first(struct frag_entry *entry, uint16_t pkt_id,
                            const uint8_t *eth, const uint8_t *data, uint32_t data_len,
                            uint64_t now) {
    if (data_len > sizeof(entry->first))
        return -1;
    frag_prepare_entry(entry, pkt_id, now);
    entry->first_len = data_len;
    memcpy(entry->first, data, data_len);
    memcpy(entry->eth_hdr, eth, 14);
    entry->got_first = 1;
    return 0;
}

static int frag_store_second(struct frag_entry *entry, uint16_t pkt_id,
                             const uint8_t *data, uint32_t data_len,
                             uint64_t now) {
    if (data_len > sizeof(entry->second))
        return -1;
    frag_prepare_entry(entry, pkt_id, now);
    entry->second_len = data_len;
    memcpy(entry->second, data, data_len);
    entry->got_second = 1;
    return 0;
}

static int frag_emit_join(struct frag_entry *entry, uint8_t *out_buf, uint32_t *out_len, int eth_len) {
    if (!entry->got_first || !entry->got_second)
        return 0;
    if (entry->first_len + entry->second_len + (uint32_t)eth_len > 4096) {
        memset(entry, 0, sizeof(*entry));
        return -1;
    }
    int off = 0;
    memcpy(out_buf, entry->eth_hdr, (size_t)eth_len);
    off += eth_len;
    memcpy(out_buf + off, entry->first, entry->first_len);
    off += (int)entry->first_len;
    if (entry->second_len > 0) {
        memcpy(out_buf + off, entry->second, entry->second_len);
        off += (int)entry->second_len;
    }
    *out_len = (uint32_t)off;
    memset(entry, 0, sizeof(*entry));
    return 1;
}

int frag_split_and_encrypt_l2(struct packet_crypto_ctx *ctx,
                              uint8_t *pkt_data, uint32_t pkt_len,
                              size_t frag0_max, uint32_t *frag0_len,
                              uint8_t *frag1, size_t frag1_max,
                              uint32_t *frag1_len) {
    if (pkt_len < 14 + 20)
        return -1;

    const uint8_t *eth_hdr = pkt_data;
    const uint8_t *ip_hdr = pkt_data + 14;
    int ip_hdr_len;
    uint8_t ip_proto;
    const uint8_t *ip_payload;
    uint32_t ip_payload_len;
    int th_len = -1;
    uint32_t app_off = 0;
    uint32_t app_len;
    uint32_t frag_overhead;
    uint32_t max_plain0;
    uint32_t fixed_plain0;
    uint32_t half1;
    uint32_t half2;
    uint16_t pkt_id;
    uint32_t frag0_plain_len;
    const uint8_t *frag1_plain;

    if (frag_require_ipv4(pkt_data, pkt_len, &ip_hdr_len) != 0)
        return -1;

    ip_proto = ip_hdr[9];
    ip_payload = pkt_data + 14 + ip_hdr_len;
    ip_payload_len = pkt_len - 14 - (uint32_t)ip_hdr_len;
    app_len = ip_payload_len;

    if (ip_proto == 6 || ip_proto == 17) {
        th_len = transport_hdr_len(ip_proto, ip_payload, ip_payload_len);
        if (th_len < 0)
            return -1;
        app_off = (uint32_t)th_len;
        app_len = ip_payload_len - app_off;
    }

    if (app_len == 0)
        return -1;

    frag_overhead = 14u + (uint32_t)crypto_layer2_frag_meta_len();
    if (frag_overhead >= FRAG_MTU)
        return -1;
    max_plain0 = FRAG_MTU - frag_overhead;
    fixed_plain0 = (uint32_t)ip_hdr_len + app_off;
    if (max_plain0 <= fixed_plain0)
        return -1;
    half1 = max_plain0 - fixed_plain0;
    if (half1 >= app_len)
        half1 = app_len - 1;
    half2 = app_len - half1;

    pkt_id = frag_next_pkt_id();
    frag0_plain_len = (th_len >= 0)
        ? (uint32_t)ip_hdr_len + (uint32_t)th_len + half1
        : (uint32_t)ip_hdr_len + half1;
    frag1_plain = (th_len >= 0) ? ip_payload + app_off + half1 : ip_payload + half1;

    if (crypto_layer2_encrypt_fragment_single(ctx, eth_hdr, frag1_plain, half2,
                                              pkt_id, 1, frag1, frag1_max, frag1_len) != 0)
        return -1;
    if (crypto_layer2_encrypt_fragment_single(ctx, eth_hdr, ip_hdr, frag0_plain_len,
                                              pkt_id, 0, pkt_data, frag0_max, frag0_len) != 0)
        return -1;
    return 0;
}

int frag_is_fragment_l2(const struct app_config *cfg,
                        const uint8_t *pkt_data, uint32_t pkt_len,
                        uint16_t *pkt_id, uint8_t *frag_index) {
    int ns, tag_off;
    uint16_t fake_ipv4;
    uint16_t et;

    (void)cfg;
    if (!pkt_id || !frag_index)
        return 0;

    ns = PACKET_CRYPTO_NONCE_BYTES;
    tag_off = ETH_HEADER_SIZE + CRYPTO_L2_CORE_ID_LEN + ns;
    if (pkt_len < (uint32_t)(tag_off + 1 + CRYPTO_L2_FRAG_TAG_SIZE))
        return 0;

    fake_ipv4 = packet_crypto_get_fake_ethertype_ipv4();
    if (!fake_ipv4)
        return 0;
    et = ((uint16_t)pkt_data[12] << 8) | pkt_data[13];
    if (et != fake_ipv4)
        return 0;
    if (pkt_data[tag_off] != CRYPTO_L2_FRAG_MAGIC)
        return 0;

    frag_read_hdr(pkt_data + tag_off + 1, pkt_id, frag_index);
    if (*frag_index > 1)
        return 0;
    return 1;
}

int frag_try_reassemble_l2(struct frag_table *ft,
                           const uint8_t *pkt_data, uint32_t pkt_len,
                           uint16_t pkt_id, uint8_t frag_index,
                           uint8_t *out_buf, uint32_t *out_len) {
    int wire_eth = crypto_layer2_wire_eth_len();
    if (pkt_len < (uint32_t)(wire_eth + 20))
        return -1;

    const uint8_t *inner = pkt_data + wire_eth;
    uint32_t inner_len = pkt_len - (uint32_t)wire_eth;
    int idx = pkt_id % FRAG_TABLE_SIZE;
    struct frag_entry *entry = &ft->entries[idx];
    uint64_t now = get_time_ns();

    if (frag_index == 0) {
        if (inner_len < 20 || (inner[0] >> 4) != 4)
            return -1;
        int ip_hdr_len = (inner[0] & 0x0F) * 4;
        if (ip_hdr_len < 20 || inner_len < (uint32_t)ip_hdr_len)
            return -1;
        if (frag_store_first(entry, pkt_id, pkt_data, inner, inner_len, now) != 0)
            return -1;
        {
            int joined = frag_emit_join(entry, out_buf, out_len, wire_eth);
            if (joined < 0)
                return -1;
            if (joined == 0)
                return 0;
            out_buf[12] = 0x08;
            out_buf[13] = 0x00;
            return 1;
        }
    }

    if (frag_index == 1) {
        if ((entry->got_first || entry->got_second) && entry->pkt_id == pkt_id &&
            (now - entry->timestamp_ns) > FRAG_TIMEOUT_NS)
            memset(entry, 0, sizeof(*entry));
        if (frag_store_second(entry, pkt_id, inner, inner_len, now) != 0)
            return -1;
        {
            int joined = frag_emit_join(entry, out_buf, out_len, wire_eth);
            if (joined < 0)
                return -1;
            if (joined == 0)
                return 0;
            out_buf[12] = 0x08;
            out_buf[13] = 0x00;
            return 1;
        }
    }

    return -1;
}
