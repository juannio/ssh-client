

#include "packet.h"
#include "mystring.h"  // my_strlen, line_len
#include "net.h"       // my_strlen, line_len
#include <arpa/inet.h> // htonl, ntohl
#include <stdio.h>     // printf, fprintf
#include <stdlib.h>
#include <string.h> // memcpy
#include <unistd.h>

ssize_t read_next_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s) {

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

int parse_name_list(unsigned char *packet_body, uint32_t *c, ssize_t total_read) {
    const int LEN_BYTES = 4;
    // printf("Current name list offset: %u\n", *c);
    unsigned char *name_list = &packet_body[*c];
    uint32_t name_list_len;
    memcpy(&name_list_len, name_list, LEN_BYTES);
    name_list_len = ntohl(name_list_len);
    if (*c + LEN_BYTES + name_list_len > total_read) {
        perror("BAD PACKAGE");
        return 1;
    }
#ifdef DEBUG
    printf("name list len: %u\n", name_list_len + LEN_BYTES);
    write(1, "**", 2);
    write(1, name_list + LEN_BYTES, name_list_len);
    write(1, "\n", 1);
#endif
    *c += name_list_len + LEN_BYTES;
    return 0;
}

void calculate_pckt_pad(const uint32_t sub_total_len, uint8_t *padding) {
    *padding = 8 - ((sub_total_len + 4) % 8);
    if (*padding < 4) {
        *padding += 8;
    }
}

void write_random_bytes(unsigned char *buf, uint8_t qty, uint32_t *c) {
    for (int i = 0; i < qty; i++) {
        char random_byte = '0';
        memcpy(buf + *c, &random_byte, 1);
        (*c)++;
    }
}

uint32_t get_name_list_total_len(const char *algo) {
    uint32_t name_list_len = (uint32_t)my_strlen(algo);
    return name_list_len + sizeof(name_list_len);
}

void write_ssh_string(unsigned char *dest, unsigned char *src, uint32_t src_length, uint32_t *c) {

    uint32_t src_length_htonl = htonl(src_length);
    memcpy(dest + *c, &src_length_htonl, sizeof(src_length));
    *c += sizeof(src_length);

    memcpy(dest + *c, src, src_length);
    *c += src_length;
}

// Working
void build_kex_packet(unsigned char *payload, uint32_t payload_len, unsigned char **packet,
                      uint32_t *packet_size) {

    // Calculate Body: Padding length + Payload + Padding
    uint32_t total_packet_len = 0;
    uint32_t body_len = 0;
    uint8_t pad_len;

    body_len += sizeof(pad_len);
    body_len += payload_len;

    calculate_pckt_pad(body_len, &pad_len);
    body_len += pad_len;
    total_packet_len = body_len + sizeof(uint32_t);

    *packet_size = total_packet_len;

    // Build packet
    *packet = malloc(total_packet_len);
    uint32_t c = 0;

    // packet len
    body_len = htonl(body_len);
    memcpy(*packet + c, &body_len, sizeof(body_len));
    c += sizeof(body_len);

    // padding len
    memcpy(*packet + c, &pad_len, sizeof(pad_len));
    c += sizeof(pad_len);

    // body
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