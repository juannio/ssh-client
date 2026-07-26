
#ifndef PACKET_H
#define PACKET_H
#include "ssh_session.h"
#include <stddef.h>    // size_t
#include <stdint.h>    // uint32_t
#include <sys/types.h> // ssize_t

ssize_t read_plain_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s);
ssize_t read_cipher_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s);
int parse_name_list(unsigned char *packet_body, uint32_t *c, ssize_t total_read);
void write_random_bytes(unsigned char *buf, uint8_t qty, uint32_t *c);
uint32_t get_name_list_total_len(const char *algo);
void write_ssh_string(unsigned char *dest, unsigned char *src, uint32_t src_length, uint32_t *c);
void build_plain_pkt(unsigned char *payload, uint32_t payload_len, unsigned char **packet,
                     uint32_t *packet_size);
void build_cipher_pkt(unsigned char *payload, uint32_t payload_len, unsigned char **packet,
                      uint32_t *packet_size, ssh_session *s);
void write_mpint(unsigned char *dest, unsigned char *num, uint32_t len, uint32_t *c);
#endif