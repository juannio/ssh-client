#ifndef NET_H
#define NET_H

#include "ssh_session.h" // ssh_session
#include <stddef.h>      // size_t

int connect_to_socket(ssh_session *session);
ssize_t read_stream_into_buffer(int fd, unsigned char *dest, size_t size, const char *info);

#endif