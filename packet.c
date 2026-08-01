

#include "packet.h"
#include "helpers.h"
#include "mystring.h"  // my_strlen, line_len
#include "net.h"       // my_strlen, line_len
#include <arpa/inet.h> // htonl, ntohl
#include <stdio.h>     // printf, fprintf
#include <stdlib.h>
#include <string.h> // memcpy
#include <unistd.h>

#include <sodium.h>

#define PLAIN_PKT_PAD_BLOCK 8

ssize_t read_plain_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s) {

    // Binary packet protocl RFC 4253
    // Each packet comes as:
    // [  4 bytes: packet_length  ][  packet  ]

    // RFC limit
    const uint32_t MAX_PKT_SIZE = 35000;

    // Get length
    uint32_t pkt_len;
    if (read_n_bytes(s->fd, (unsigned char *)&pkt_len, 4) <= 0)
        return -1;
    pkt_len = ntohl(pkt_len);

    if (pkt_len > MAX_PKT_SIZE)
        return -1;
    if (buf_len < pkt_len)
        return -1;

    // Read the rest of the packet
    if (read_n_bytes(s->fd, buf, pkt_len) <= 0)
        return -1;

    return pkt_len;
}

void calculate_pckt_pad(const uint32_t sub_total_len, uint8_t *padding, uint32_t offset,
                        uint32_t block) {
    *padding = block - ((sub_total_len + offset) % block);
    if (*padding < 4) {
        *padding += block;
    }
}

void write_random_bytes(unsigned char *buf, uint8_t qty, uint32_t *c) {
    for (int i = 0; i < qty; i++) {
        char random_byte = '0';
        memcpy(buf + *c, &random_byte, 1);
        (*c)++;
    }
}

void write_ssh_string(unsigned char *dest, unsigned char *src, uint32_t src_length, uint32_t *c) {

    uint32_t src_length_htonl = htonl(src_length);
    memcpy(dest + *c, &src_length_htonl, sizeof(src_length));
    *c += sizeof(src_length);

    memcpy(dest + *c, src, src_length);
    *c += src_length;
}

// Wrap a payload into package:   [ Body len ][ Padding len ][ Payload ][ Padding ]
//                                            |--------------body-----------------|
//                                |--------------p a c k a g e--------------------|
void build_plain_pkt(unsigned char *payload, uint32_t payload_len, unsigned char **packet,
                     uint32_t *packet_size) {

    // Calculate Body: Padding length + Payload + Padding
    uint32_t total_packet_len = 0;
    uint32_t body_len = 0;
    uint8_t pad_len;

    body_len += sizeof(pad_len);
    body_len += payload_len;

    calculate_pckt_pad(body_len, &pad_len, sizeof(uint32_t), PLAIN_PKT_PAD_BLOCK);
    body_len += pad_len;
    total_packet_len = body_len + sizeof(uint32_t);

    // Build packet
    *packet_size = total_packet_len;
    *packet = malloc(total_packet_len);
    uint32_t c = 0;

    // body len
    body_len = htonl(body_len);
    memcpy(*packet + c, &body_len, sizeof(body_len));
    c += sizeof(body_len);

    // padding len
    memcpy(*packet + c, &pad_len, sizeof(pad_len));
    c += sizeof(pad_len);

    // payload
    memcpy(*packet + c, payload, payload_len);
    c += payload_len;

    // padding fill
    write_random_bytes(*packet, pad_len, &c);
}

void write_mpint(unsigned char *dest, unsigned char *num, uint32_t len, uint32_t *c) {

    // If first byte of secret is  >= 0x80, then mpint is negative
    // Needs to be positive
    int needs_pad = (num[0] >= 0x80) ? 1 : 0;
    uint32_t total_len = htonl(len + needs_pad);

    memcpy(dest + *c, &total_len, sizeof(uint32_t));
    *c += sizeof(uint32_t);

    // Attach 0x00 (positive) at begining
    if (needs_pad) {
        dest[*c] = 0x00;
        *c += sizeof(uint8_t);
    }

    memcpy(dest + *c, num, len);
    *c += len;
}

// Simple first version of the dispatcher loop. We look for a specific message type in
// the stream sent by the server (we need to somehow save the 'discarded' packets tho).
ssize_t read_message_type(unsigned char *pkt, uint32_t pkt_len, uint8_t msg_t, ssh_session *s) {
    ssize_t n;
    while ((uint8_t)pkt[1] != msg_t) {
        n = read_cipher_pkt(pkt, pkt_len, s);
        printf("Packet received: \n");
        if ((uint8_t)pkt[1] == msg_t) {
            printf("Message type %u received!: \n", msg_t);
        }
        print_hex(pkt, n);
    }
    return n;
}