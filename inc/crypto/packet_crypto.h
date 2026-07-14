#ifndef PACKET_CRYPTO_H
#define PACKET_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define AES_MAX_KEY_SIZE      32
#define AES128_IV_SIZE        16
#define AES_GCM_TAG_SIZE      16
#define ETH_HEADER_SIZE       14
#define PACKET_CRYPTO_NONCE_BYTES 12

#define PROTO_FLAG_IPV4  0

#define KEY_SLOT_PREV    0
#define KEY_SLOT_CURRENT 1
#define KEY_SLOT_NEXT    2
#define KEY_SLOT_COUNT   3

struct packet_crypto_ctx {
    uint8_t master_key[AES_MAX_KEY_SIZE];
    uint8_t keys[KEY_SLOT_COUNT][AES_MAX_KEY_SIZE];
    bool initialized;
};

int packet_crypto_init(struct packet_crypto_ctx *ctx,
                       const uint8_t master_key[AES_MAX_KEY_SIZE]);

void packet_crypto_cleanup(struct packet_crypto_ctx *ctx);

uint32_t packet_crypto_next_counter(void);
void packet_crypto_reset_counter(void);

const uint8_t *packet_crypto_get_key(struct packet_crypto_ctx *ctx, int slot);

int packet_decrypt(struct packet_crypto_ctx *ctx,
                   uint8_t *packet,
                   size_t pkt_len);

void packet_crypto_set_fake_ethertype(uint16_t fake_ipv4);
uint16_t packet_crypto_get_fake_ethertype_ipv4(void);

static inline int packet_crypto_get_nonce_size(void)
{
    return PACKET_CRYPTO_NONCE_BYTES;
}

int crypto_aes_gcm_encrypt(const uint8_t key[AES_MAX_KEY_SIZE],
                           const uint8_t *nonce, int nonce_len,
                           uint8_t *data, int len,
                           uint8_t tag_out[AES_GCM_TAG_SIZE]);

int crypto_aes_gcm_decrypt(const uint8_t key[AES_MAX_KEY_SIZE],
                           const uint8_t *nonce, int nonce_len,
                           uint8_t *data, int len,
                           const uint8_t tag[AES_GCM_TAG_SIZE]);

void crypto_generate_nonce(uint32_t counter, uint8_t proto_flag,
                           uint8_t *out_nonce, int *out_nonce_len);

uint16_t crypto_calc_ip_checksum(const uint8_t *ip_hdr, int hdr_len);
uint16_t crypto_calc_tcp_checksum(const uint8_t *ip_hdr, int ip_hdr_len,
                                   const uint8_t *tcp_seg, int tcp_seg_len);
uint16_t crypto_calc_udp_checksum(const uint8_t *ip_hdr, int ip_hdr_len,
                                   const uint8_t *udp_seg, int udp_seg_len);

#endif
