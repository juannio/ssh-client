
#ifndef CIPHER_H
#define CIPHER_H

#include "ssh_session.h"
#include <stdint.h>    // uint32_t
#include <sys/types.h> // ssize_t

ssize_t read_cipher_pkt(unsigned char *buf, const uint32_t buf_len, ssh_session *s);
void send_cipher_packet(unsigned char *payload, uint32_t paylaod_len, ssh_session *s);
#endif