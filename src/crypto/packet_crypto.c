#include "../../inc/crypto/packet_crypto.h"
#include "../../inc/crypto/crypto_layer2.h"
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdatomic.h>

static uint16_t g_fake_ethertype_ipv4;
static atomic_uint_fast32_t g_nonce_counter;

static __thread EVP_CIPHER_CTX *tls_gcm_enc_ctx;
static __thread EVP_CIPHER_CTX *tls_gcm_dec_ctx;
static __thread uint8_t tls_gcm_enc_key[AES_MAX_KEY_SIZE];
static __thread uint8_t tls_gcm_dec_key[AES_MAX_KEY_SIZE];
static __thread int tls_gcm_enc_key_len;
static __thread int tls_gcm_dec_key_len;
static __thread int tls_gcm_enc_nonce_len;
static __thread int tls_gcm_dec_nonce_len;
static __thread uint8_t tls_nonce_salt[16];
static __thread int tls_salt_initialized;

static EVP_CIPHER_CTX *tls_ctx_get(EVP_CIPHER_CTX **slot)
{
    if (!*slot)
        *slot = EVP_CIPHER_CTX_new();
    return *slot;
}

static void tls_gcm_invalidate_enc(void)
{
    tls_gcm_enc_key_len = 0;
    if (tls_gcm_enc_ctx)
        EVP_CIPHER_CTX_reset(tls_gcm_enc_ctx);
}

static void tls_gcm_invalidate_dec(void)
{
    tls_gcm_dec_key_len = 0;
    if (tls_gcm_dec_ctx)
        EVP_CIPHER_CTX_reset(tls_gcm_dec_ctx);
}

static int gcm_bind_key(EVP_CIPHER_CTX *evp, int enc, const uint8_t *key, int nonce_len,
                        uint8_t *cached_key, int *cached_key_len, int *cached_nonce_len)
{
    int ks = AES_MAX_KEY_SIZE;
    int key_changed = *cached_key_len != ks || memcmp(cached_key, key, (size_t)ks) != 0;
    int nonce_changed = *cached_nonce_len != nonce_len;

    if (!key_changed && !nonce_changed)
        return 0;
    if (EVP_CIPHER_CTX_reset(evp) != 1)
        return -1;

    if (enc) {
        if (EVP_EncryptInit_ex(evp, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
            return -1;
        if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, nonce_len, NULL) != 1)
            return -1;
        if (EVP_EncryptInit_ex(evp, NULL, NULL, key, NULL) != 1)
            return -1;
    } else {
        if (EVP_DecryptInit_ex(evp, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
            return -1;
        if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, nonce_len, NULL) != 1)
            return -1;
        if (EVP_DecryptInit_ex(evp, NULL, NULL, key, NULL) != 1)
            return -1;
    }

    memcpy(cached_key, key, (size_t)ks);
    *cached_key_len = ks;
    *cached_nonce_len = nonce_len;
    return 0;
}

void packet_crypto_set_fake_ethertype(uint16_t fake_ipv4)
{
    g_fake_ethertype_ipv4 = fake_ipv4;
}

uint16_t packet_crypto_get_fake_ethertype_ipv4(void)
{
    return g_fake_ethertype_ipv4;
}

uint32_t packet_crypto_next_counter(void)
{
    return atomic_fetch_add(&g_nonce_counter, 1) & 0x7FFFFFFFu;
}

void packet_crypto_reset_counter(void)
{
    atomic_store(&g_nonce_counter, 0);
}

const uint8_t *packet_crypto_get_key(struct packet_crypto_ctx *ctx, int slot)
{
    if (!ctx || slot < 0 || slot >= KEY_SLOT_COUNT)
        return NULL;
    return ctx->keys[slot];
}

int packet_crypto_init(struct packet_crypto_ctx *ctx, const uint8_t master_key[AES_MAX_KEY_SIZE])
{
    if (!ctx || !master_key)
        return -1;

    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->master_key, master_key, AES_MAX_KEY_SIZE);
    memcpy(ctx->keys[KEY_SLOT_PREV], master_key, AES_MAX_KEY_SIZE);
    memcpy(ctx->keys[KEY_SLOT_CURRENT], master_key, AES_MAX_KEY_SIZE);
    memcpy(ctx->keys[KEY_SLOT_NEXT], master_key, AES_MAX_KEY_SIZE);
    ctx->initialized = true;
    packet_crypto_reset_counter();
    return tls_ctx_get(&tls_gcm_enc_ctx) && tls_ctx_get(&tls_gcm_dec_ctx) ? 0 : -1;
}

void packet_crypto_cleanup(struct packet_crypto_ctx *ctx)
{
    if (ctx) {
        memset(ctx->master_key, 0, sizeof(ctx->master_key));
        memset(ctx->keys, 0, sizeof(ctx->keys));
        ctx->initialized = false;
    }
    if (tls_gcm_enc_ctx) {
        EVP_CIPHER_CTX_free(tls_gcm_enc_ctx);
        tls_gcm_enc_ctx = NULL;
    }
    if (tls_gcm_dec_ctx) {
        EVP_CIPHER_CTX_free(tls_gcm_dec_ctx);
        tls_gcm_dec_ctx = NULL;
    }
    tls_gcm_enc_key_len = 0;
    tls_gcm_dec_key_len = 0;
}

int crypto_aes_gcm_encrypt(const uint8_t key[AES_MAX_KEY_SIZE], const uint8_t *nonce, int nonce_len,
                           uint8_t *data, int len, uint8_t tag_out[AES_GCM_TAG_SIZE])
{
    EVP_CIPHER_CTX *evp;
    int out_len;

    if (len <= 0)
        return 0;
    if (!key || !nonce || !data || !tag_out)
        return -1;

    evp = tls_ctx_get(&tls_gcm_enc_ctx);
    if (!evp)
        return -1;
    if (gcm_bind_key(evp, 1, key, nonce_len, tls_gcm_enc_key, &tls_gcm_enc_key_len,
                     &tls_gcm_enc_nonce_len) != 0) {
        tls_gcm_invalidate_enc();
        return -1;
    }
    if (EVP_EncryptInit_ex(evp, NULL, NULL, NULL, nonce) != 1 ||
        EVP_EncryptUpdate(evp, data, &out_len, data, len) != 1 ||
        EVP_EncryptFinal_ex(evp, data + out_len, &out_len) != 1 ||
        EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_GET_TAG, AES_GCM_TAG_SIZE, tag_out) != 1) {
        tls_gcm_invalidate_enc();
        return -1;
    }
    return 0;
}

int crypto_aes_gcm_decrypt(const uint8_t key[AES_MAX_KEY_SIZE], const uint8_t *nonce, int nonce_len,
                           uint8_t *data, int len, const uint8_t tag[AES_GCM_TAG_SIZE])
{
    EVP_CIPHER_CTX *evp;
    int out_len;

    if (len <= 0)
        return 0;
    if (!key || !nonce || !data || !tag)
        return -1;

    evp = tls_ctx_get(&tls_gcm_dec_ctx);
    if (!evp)
        return -1;
    if (gcm_bind_key(evp, 0, key, nonce_len, tls_gcm_dec_key, &tls_gcm_dec_key_len,
                     &tls_gcm_dec_nonce_len) != 0) {
        tls_gcm_invalidate_dec();
        return -1;
    }
    if (EVP_DecryptInit_ex(evp, NULL, NULL, NULL, nonce) != 1 ||
        EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_TAG, AES_GCM_TAG_SIZE, (void *)tag) != 1 ||
        EVP_DecryptUpdate(evp, data, &out_len, data, len) != 1 ||
        EVP_DecryptFinal_ex(evp, data + out_len, &out_len) != 1) {
        tls_gcm_invalidate_dec();
        return -1;
    }
    return 0;
}

void crypto_generate_nonce(uint32_t counter, uint8_t proto_flag, uint8_t *out_nonce,
                           int *out_nonce_len)
{
    const int ns = PACKET_CRYPTO_NONCE_BYTES;

    out_nonce[0] = (uint8_t)((proto_flag << 7) | ((counter >> 24) & 0x7F));
    out_nonce[1] = (uint8_t)((counter >> 16) & 0xFF);
    out_nonce[2] = (uint8_t)((counter >> 8) & 0xFF);
    out_nonce[3] = (uint8_t)(counter & 0xFF);
    if (!tls_salt_initialized) {
        RAND_bytes(tls_nonce_salt, (int)sizeof(tls_nonce_salt));
        tls_salt_initialized = 1;
    }
    memcpy(out_nonce + 4, tls_nonce_salt, (size_t)(ns - 4));
    *out_nonce_len = ns;
}

uint16_t crypto_calc_ip_checksum(const uint8_t *ip_hdr, int hdr_len)
{
    uint32_t sum = 0;
    for (int i = 0; i < hdr_len; i += 2) {
        uint16_t word = (uint16_t)((uint16_t)ip_hdr[i] << 8);
        if (i + 1 < hdr_len)
            word |= ip_hdr[i + 1];
        sum += word;
    }
    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

uint16_t crypto_calc_tcp_checksum(const uint8_t *ip_hdr, int ip_hdr_len, const uint8_t *tcp_seg,
                                  int tcp_seg_len)
{
    uint32_t sum = 0;
    if (ip_hdr_len < 20 || tcp_seg_len < 20)
        return 0;
    sum += ((uint16_t)ip_hdr[12] << 8) | ip_hdr[13];
    sum += ((uint16_t)ip_hdr[14] << 8) | ip_hdr[15];
    sum += ((uint16_t)ip_hdr[16] << 8) | ip_hdr[17];
    sum += ((uint16_t)ip_hdr[18] << 8) | ip_hdr[19];
    sum += 6;
    sum += (uint16_t)(tcp_seg_len & 0xFFFF);
    for (int i = 0; i < tcp_seg_len; i += 2) {
        uint16_t word = (i == 16 && i + 2 <= tcp_seg_len)
            ? 0
            : (uint16_t)(((uint16_t)tcp_seg[i] << 8) | (i + 1 < tcp_seg_len ? tcp_seg[i + 1] : 0));
        sum += word;
    }
    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

uint16_t crypto_calc_udp_checksum(const uint8_t *ip_hdr, int ip_hdr_len, const uint8_t *udp_seg,
                                  int udp_seg_len)
{
    uint32_t sum = 0;
    uint16_t udp_len;
    if (ip_hdr_len < 20 || udp_seg_len < 8)
        return 0;
    udp_len = (uint16_t)(((uint16_t)udp_seg[4] << 8) | udp_seg[5]);
    if (udp_len < 8)
        udp_len = 8;
    if (udp_len > (uint16_t)udp_seg_len)
        udp_len = (uint16_t)udp_seg_len;
    sum += ((uint16_t)ip_hdr[12] << 8) | ip_hdr[13];
    sum += ((uint16_t)ip_hdr[14] << 8) | ip_hdr[15];
    sum += ((uint16_t)ip_hdr[16] << 8) | ip_hdr[17];
    sum += ((uint16_t)ip_hdr[18] << 8) | ip_hdr[19];
    sum += 17;
    sum += udp_len;
    for (int i = 0; i < (int)udp_len; i += 2) {
        uint16_t word = (uint16_t)((uint16_t)udp_seg[i] << 8);
        if (i + 1 < (int)udp_len)
            word |= udp_seg[i + 1];
        sum += word;
    }
    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

int packet_decrypt(struct packet_crypto_ctx *ctx, uint8_t *packet, size_t pkt_len)
{
    return crypto_layer2_decrypt(ctx, packet, pkt_len);
}
