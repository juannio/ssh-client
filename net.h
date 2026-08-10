#ifndef NET_H
#define NET_H

#include "ssh_session.h" // ssh_session
#include <stddef.h>      // size_t

int connect_to_socket(ssh_session *session);
ssize_t read_n_bytes(int fd, unsigned char *buf, uint32_t n);
void cpy_uint32_big_endian(uint32_t src, unsigned char *dest, uint32_t *c);
void extract_uint32_big_endian(uint32_t *dest, unsigned char *src);
#endif