#include "../../inc/crypto/crypto_layer2.h"
#include "../../inc/core/interface.h"
#include "../../inc/core/config.h"
#include <string.h>

#define L2_FRAG_MAGIC      CRYPTO_L2_FRAG_MAGIC
#define MIN_ETH_PKT        (ETH_HEADER_SIZE + 8)

#define likely(x)   __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

static __thread uint8_t tls_l2_worker_idx;

static inline int l2_pkt_fake_ethertype(const uint8_t *packet) {
    uint16_t fake = packet_crypto_get_fake_ethertype_ipv4();
    if (!fake)
        return 0;
    uint16_t et = ((uint16_t)packet[12] << 8) | packet[13];
    return et == fake;
}

void crypto_layer2_bind_worker_idx(uint8_t worker_idx)
{
    tls_l2_worker_idx = worker_idx;
}

uint8_t crypto_layer2_worker_idx(void)
{
    return tls_l2_worker_idx;
}

static inline int l2_enc_start_offset(int nonce_size) {
    return CRYPTO_L2_NONCE_OFF + nonce_size;
}

static inline int l2_frag_magic_offset(int nonce_size) {
    return CRYPTO_L2_NONCE_OFF + nonce_size;
}

static inline int l2_frag_enc_start_offset(int nonce_size) {
    return CRYPTO_L2_NONCE_OFF + nonce_size + 1 + CRYPTO_L2_FRAG_TAG_SIZE;
}

static void l2_write_wire_header(uint8_t *packet, const uint8_t *nonce, int nonce_size)
{
    uint16_t fake = packet_crypto_get_fake_ethertype_ipv4();
    packet[12] = (uint8_t)(fake >> 8);
    packet[13] = (uint8_t)(fake & 0xFF);
    packet[CRYPTO_L2_CORE_ID_OFF] = crypto_layer2_worker_idx();
    memcpy(packet + CRYPTO_L2_NONCE_OFF, nonce, (size_t)nonce_size);
}

int crypto_layer2_read_worker_idx(const uint8_t *packet, uint32_t pkt_len, uint8_t *worker_idx_out)
{
    if (!packet || !worker_idx_out || pkt_len < CRYPTO_L2_NONCE_OFF)
        return -1;
    if (!l2_pkt_fake_ethertype(packet))
        return -1;
    *worker_idx_out = packet[CRYPTO_L2_CORE_ID_OFF];
    return 0;
}

static inline int l2_wire_nonce_size(void) {
    return PACKET_CRYPTO_NONCE_BYTES;
}

static inline int pkt_is_ipv4_eth(const uint8_t *packet) {
    uint16_t et = ((uint16_t)packet[12] << 8) | packet[13];
    return et == 0x0800;
}

static int l2_has_fake_ethertype(const uint8_t *packet) {
    return l2_pkt_fake_ethertype(packet);
}

int crypto_layer2_wire_eth_len(void) {
    return ETH_HEADER_SIZE;
}

int crypto_layer2_frag_meta_len(void) {
    int nonce_size = packet_crypto_get_nonce_size();
    return CRYPTO_L2_CORE_ID_LEN + nonce_size + 1 + CRYPTO_L2_FRAG_TAG_SIZE + AES_GCM_TAG_SIZE;
}

int crypto_layer2_encrypt(struct packet_crypto_ctx *ctx, uint8_t *packet, size_t pkt_len) {
    if (unlikely(!ctx || !ctx->initialized || !packet || pkt_len < MIN_ETH_PKT))
        return -1;
    if (!pkt_is_ipv4_eth(packet))
        return (int)pkt_len;
    if (!packet_crypto_get_fake_ethertype_ipv4())
        return (int)pkt_len;

    const int nonce_size = packet_crypto_get_nonce_size();
    const int l2_enc_start = l2_enc_start_offset(nonce_size);
    uint32_t counter = packet_crypto_next_counter();
    uint8_t nonce[16];
    int nonce_len;
    uint8_t tag[AES_GCM_TAG_SIZE];
    const uint8_t *key;
    const size_t payload_len = pkt_len - ETH_HEADER_SIZE;

    crypto_generate_nonce(counter, PROTO_FLAG_IPV4, nonce, &nonce_len);
    key = packet_crypto_get_key(ctx, KEY_SLOT_CURRENT);
    if (!key)
        return -1;

    memmove(packet + l2_enc_start, packet + ETH_HEADER_SIZE, payload_len);
    l2_write_wire_header(packet, nonce, nonce_size);

    if (unlikely(crypto_aes_gcm_encrypt(key, nonce, nonce_len,
                                        packet + l2_enc_start, (int)payload_len, tag) != 0))
        return -1;
    memcpy(packet + l2_enc_start + payload_len, tag, AES_GCM_TAG_SIZE);
    return (int)(l2_enc_start + payload_len + AES_GCM_TAG_SIZE);
}

int crypto_layer2_decrypt(struct packet_crypto_ctx *ctx, uint8_t *packet, size_t pkt_len) {
    if (unlikely(!ctx || !ctx->initialized || !packet))
        return -1;

    const int wire_ns = l2_wire_nonce_size();
    const int l2_enc_start = l2_enc_start_offset(wire_ns);
    uint8_t nonce[16];
    size_t enc_len;
    uint8_t tag[AES_GCM_TAG_SIZE];
    const uint8_t *key;
    uint8_t *work_ptr;

    if (unlikely(pkt_len < (size_t)l2_enc_start))
        return -1;
    if (!l2_has_fake_ethertype(packet))
        return (int)pkt_len;

    if (pkt_len >= (size_t)(l2_frag_magic_offset(wire_ns) + 1) &&
        packet[l2_frag_magic_offset(wire_ns)] == L2_FRAG_MAGIC)
        return (int)pkt_len;

    if (unlikely(pkt_len < (size_t)(l2_enc_start + AES_GCM_TAG_SIZE)))
        return -1;

    memcpy(nonce, packet + CRYPTO_L2_NONCE_OFF, (size_t)wire_ns);
    enc_len = pkt_len - (size_t)l2_enc_start - AES_GCM_TAG_SIZE;
    memcpy(tag, packet + l2_enc_start + enc_len, AES_GCM_TAG_SIZE);

    key = packet_crypto_get_key(ctx, KEY_SLOT_CURRENT);
    if (!key)
        return -1;
    work_ptr = packet + l2_enc_start;

    if (unlikely(crypto_aes_gcm_decrypt(key, nonce, wire_ns, work_ptr, (int)enc_len, tag) != 0))
        return -1;

    if (work_ptr[0] == 0x08 && work_ptr[1] == 0x00) {
        packet[12] = 0x08;
        packet[13] = 0x00;
        memmove(packet + ETH_HEADER_SIZE, work_ptr + 2, enc_len - 2);
        return (int)(ETH_HEADER_SIZE + enc_len - 2);
    }

    packet[12] = 0x08;
    packet[13] = 0x00;
    memmove(packet + ETH_HEADER_SIZE, work_ptr, enc_len);
    return (int)(ETH_HEADER_SIZE + enc_len);
}

static void l2_write_frag_tag(uint8_t *buf, uint16_t pkt_id, uint8_t frag_index) {
    buf[0] = (uint8_t)(pkt_id >> 8);
    buf[1] = (uint8_t)(pkt_id & 0xFF);
    buf[2] = frag_index;
    buf[3] = 0;
}

static void l2_read_frag_tag(const uint8_t *buf, uint16_t *pkt_id, uint8_t *frag_index) {
    *pkt_id = ((uint16_t)buf[0] << 8) | buf[1];
    *frag_index = buf[2];
}

int crypto_layer2_encrypt_fragment_single(struct packet_crypto_ctx *ctx,
    const uint8_t *eth_hdr,
    const uint8_t *enc_plain, uint32_t enc_plain_len,
    uint16_t pkt_id, uint8_t frag_index,
    uint8_t *out_buf, size_t out_max, uint32_t *out_len) {
    if (!ctx || !ctx->initialized || !eth_hdr || !enc_plain || !out_buf || !out_len)
        return -1;
    if (enc_plain_len == 0 || !pkt_is_ipv4_eth(eth_hdr))
        return -1;
    if (!packet_crypto_get_fake_ethertype_ipv4())
        return -1;

    {
        int nonce_size = packet_crypto_get_nonce_size();
        int enc_off = l2_frag_enc_start_offset(nonce_size);
        size_t need = (size_t)enc_off + enc_plain_len + AES_GCM_TAG_SIZE;
        uint32_t counter;
        uint8_t nonce[16];
        int nonce_len;
        const uint8_t *key;
        uint8_t tag[AES_GCM_TAG_SIZE];

        if (need > out_max)
            return -1;

        memcpy(out_buf, eth_hdr, ETH_HEADER_SIZE);
        counter = packet_crypto_next_counter();
        crypto_generate_nonce(counter, PROTO_FLAG_IPV4, nonce, &nonce_len);
        key = packet_crypto_get_key(ctx, KEY_SLOT_CURRENT);
        if (!key)
            return -1;

        memmove(out_buf + enc_off, enc_plain, enc_plain_len);
        l2_write_wire_header(out_buf, nonce, nonce_size);
        out_buf[l2_frag_magic_offset(nonce_size)] = L2_FRAG_MAGIC;
        l2_write_frag_tag(out_buf + l2_frag_magic_offset(nonce_size) + 1, pkt_id, frag_index);

        if (crypto_aes_gcm_encrypt(key, nonce, nonce_len, out_buf + enc_off, (int)enc_plain_len,
                                   tag) != 0)
            return -1;
        memcpy(out_buf + enc_off + enc_plain_len, tag, AES_GCM_TAG_SIZE);
        *out_len = (uint32_t)(enc_off + enc_plain_len + AES_GCM_TAG_SIZE);
        return 0;
    }
}

int crypto_layer2_decrypt_fragment(struct packet_crypto_ctx *ctx,
    uint8_t *packet, size_t pkt_len,
    uint16_t *out_pkt_id, uint8_t *out_frag_index) {
    if (!ctx || !ctx->initialized || !packet || !out_pkt_id || !out_frag_index)
        return -1;

    {
        int wire_ns = l2_wire_nonce_size();
        int enc_off = l2_frag_enc_start_offset(wire_ns);
        uint8_t nonce[16];
        size_t total_after;
        size_t enc_len;
        uint8_t tag[AES_GCM_TAG_SIZE];
        const uint8_t *key;

        if (pkt_len < (size_t)enc_off || !l2_has_fake_ethertype(packet))
            return -1;
        if (packet[l2_frag_magic_offset(wire_ns)] != L2_FRAG_MAGIC)
            return -1;

        l2_read_frag_tag(packet + l2_frag_magic_offset(wire_ns) + 1,
                         out_pkt_id, out_frag_index);

        memcpy(nonce, packet + CRYPTO_L2_NONCE_OFF, (size_t)wire_ns);
        total_after = pkt_len - (size_t)enc_off;
        if (total_after < AES_GCM_TAG_SIZE)
            return -1;
        enc_len = total_after - AES_GCM_TAG_SIZE;
        memcpy(tag, packet + enc_off + enc_len, AES_GCM_TAG_SIZE);

        key = packet_crypto_get_key(ctx, KEY_SLOT_CURRENT);
        if (!key)
            return -1;
        if (crypto_aes_gcm_decrypt(key, nonce, wire_ns, packet + enc_off, (int)enc_len, tag) != 0)
            return -1;
        memmove(packet + ETH_HEADER_SIZE, packet + enc_off, enc_len);
        return (int)(ETH_HEADER_SIZE + enc_len);
    }
}
