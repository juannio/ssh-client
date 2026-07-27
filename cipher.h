
#ifndef CIPHER_H
#define CIPHER_H

#include "ssh_session.h"
#include <stdint.h>    // uint32_t
#include <sys/types.h> // ssize_t

ssize_t read_cipher_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s);
void build_cipher_pkt(unsigned char *payload, uint32_t payload_len, unsigned char **packet,
                      uint32_t *packet_size, ssh_session *s);
#endif