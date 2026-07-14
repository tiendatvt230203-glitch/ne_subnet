#ifndef FRAGMENT_H
#define FRAGMENT_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include "config.h"
#include "packet_crypto.h"
#include "crypto_layer2.h"

#define FRAG_MTU            1500
#define FRAG_TABLE_SIZE     4096
#define FRAG_TIMEOUT_NS     (200ULL * 1000000ULL)

struct frag_entry {
    uint16_t pkt_id;
    uint8_t  first[1600];
    uint8_t  second[1600];
    uint32_t first_len;
    uint32_t second_len;
    uint8_t  eth_hdr[14];
    uint64_t timestamp_ns;
    uint8_t  got_first;
    uint8_t  got_second;
};

struct frag_table {
    struct frag_entry entries[FRAG_TABLE_SIZE];
};

uint16_t frag_next_pkt_id(void);
void frag_table_init(struct frag_table *ft);
void frag_table_gc_at(struct frag_table *ft, uint64_t now_ns);

static inline int frag_need_split_l2(uint32_t pkt_len) {
    return (pkt_len + crypto_layer2_frag_meta_len()) > FRAG_MTU;
}

int frag_split_and_encrypt_l2(struct packet_crypto_ctx *ctx,
                              uint8_t *pkt_data, uint32_t pkt_len,
                              size_t frag0_max, uint32_t *frag0_len,
                              uint8_t *frag1, size_t frag1_max,
                              uint32_t *frag1_len);

int frag_is_fragment_l2(const struct app_config *cfg,
                        const uint8_t *pkt_data, uint32_t pkt_len,
                        uint16_t *pkt_id, uint8_t *frag_index);

int frag_try_reassemble_l2(struct frag_table *ft,
                           const uint8_t *pkt_data, uint32_t pkt_len,
                           uint16_t pkt_id, uint8_t frag_index,
                           uint8_t *out_buf, uint32_t *out_len);

#endif
