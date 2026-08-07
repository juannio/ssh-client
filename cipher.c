

#include "cipher.h"
#include "helpers.h"
#include "net.h"
#include "packet.h"
#include <arpa/inet.h>
#include <sodium.h>
#include <string.h> // memcpy
#include <unistd.h> // read, write
#define CIPHER_PKT_PAD_BLOCK 16

void increment_nonce(unsigned char *iv) {
    // printf("memory rcv: %p\n", iv[7]);
    for (int i = 7; i >= 0; i--) {
        if (++iv[i] != 0)
            break;
    }
}

ssize_t read_cipher_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s) {

    // Binary packet protocl RFC 4253
    // Each packet comes as:
    // [  4 bytes: packet_length  ][  packet  ][tag: 16 bytes]

    // RFC limit
    const uint32_t MAX_PKT_SIZE = 35000;

    // Get length
    uint32_t pkt_len;
    if (read_n_bytes(s->fd, (unsigned char *)&pkt_len, 4) <= 0)
        return -1;
    uint32_t pkt_len_ntohl = ntohl(pkt_len);

    if (pkt_len_ntohl > MAX_PKT_SIZE)
        return -1;
    if (buf_len < pkt_len_ntohl)
        return -1;

    // Read the rest of the packet
    if (read_n_bytes(s->fd, buf, pkt_len_ntohl) <= 0)
        return -1;

    // Read fina tag bytes (16)
    if (read_n_bytes(s->fd, buf + pkt_len_ntohl, 16) <= 0)
        return -1;

    //. DECHIPER
    unsigned char decrypted[1024];
    unsigned long long decrypted_len;

    if (crypto_aead_aes256gcm_decrypt(decrypted, &decrypted_len, NULL, buf, pkt_len_ntohl + 16,
                                      (unsigned char *)&pkt_len, 4, s->iv_s2c,
                                      s->enc_key_s2c) != 0) {
        fprintf(stderr, "decrypt failed - tag invalid\n");
        return -1;
    }
    // print_hex(s->iv_s2c, 12);
    // printf("memory sent: %p\n", &(s->iv_s2c[4]));
    increment_nonce(&(s->iv_s2c[4]));

    // TODO: return decrypted message
    memcpy(buf, decrypted, decrypted_len);
    return decrypted_len;
}

static void build_cipher_pkt(unsigned char *payload, uint32_t payload_len, unsigned char **packet,
                             uint32_t *packet_size, ssh_session *s) {

    //. CALCULATE BODY: Padding length + Payload + Padding
    uint32_t body_len = 0;
    uint8_t pad_len;

    body_len += sizeof(pad_len);
    body_len += payload_len;

    calculate_pckt_pad(body_len, &pad_len, 0, CIPHER_PKT_PAD_BLOCK);
    body_len += pad_len;

    //. BUILD BODY
    unsigned char *body = malloc(body_len);
    uint32_t body_c = 0;

    // padding len
    memcpy(body + body_c, &pad_len, sizeof(pad_len));
    body_c += sizeof(pad_len);

    // body
    memcpy(body + body_c, payload, payload_len);
    body_c += payload_len;

    // padding fill
    write_random_bytes(body, pad_len, &body_c);

    //. CIPHER
    unsigned char ciphertext[256];
    unsigned long long ciphertext_len;
    uint32_t body_len_be = htonl(body_len);

    crypto_aead_aes256gcm_encrypt(ciphertext, &ciphertext_len, body, body_len,
                                  (unsigned char *)&body_len_be, sizeof(body_len), NULL, s->iv_c2s,
                                  s->enc_key_c2s);
    free(body);
    increment_nonce(&(s->iv_c2s[4]));

    //. PACKET
    *packet_size = sizeof(body_len) + ciphertext_len;
    *packet = malloc(*packet_size);
    uint32_t packet_c = 0;

    memcpy(*packet, &body_len_be, sizeof(body_len_be));
    packet_c += sizeof(body_len_be);

    memcpy(*packet + packet_c, ciphertext, ciphertext_len);
}

void send_cipher_packet(unsigned char *payload, uint32_t paylaod_len, ssh_session *s) {

    // Build packet and cipher
    unsigned char *pkt = NULL;
    uint32_t pkt_size;
    build_cipher_pkt(payload, paylaod_len, &pkt, &pkt_size, s);

    // Send
    write(s->fd, pkt, pkt_size);
    free(pkt);
}