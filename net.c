#include <arpa/inet.h>  // htons(), inet_addr()
#include <netinet/in.h> // struct sockaddr_in, AF_INET
#include <stdio.h>      //
#include <string.h>     // memcpy
#include <sys/socket.h> // connect(), struct sockaddr
#include <sys/types.h>  // ssize_t
#include <unistd.h>

#include "net.h"

#define UINT32_T_SIZE 4

static int create_socket(void) {
    // Create socket
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        perror("socket");
        return -1;
    }
    return fd;
}

int connect_to_socket(ssh_session *session) {
    // connect syscalls receives port and remote IP

    session->fd = create_socket();
    if (session->fd == -1) {
        return 1;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET; // Internet addr family
    addr.sin_port = htons(22); // SSH
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    int r = connect(session->fd, (struct sockaddr *)&addr, sizeof(addr));
    if (r == -1) {
        perror("connect");
        return 1;
    }
    write(1, "Connected", 9);
    write(1, "\n", 1);
    return 0;
}

ssize_t read_n_bytes(int fd, unsigned char *buf, uint32_t n) {
    ssize_t total_read = 0;
    while (total_read < n) {
        ssize_t r = read(fd, buf + total_read, n - total_read);
        if (r <= 0)
            return -1;
        total_read += r;
    }
    return total_read;
}

// Convert to BE and put it into package
void cpy_uint32_big_endian(uint32_t src, unsigned char *dest, uint32_t *c) {
    uint32_t big_endian_src = htonl(src);
    memcpy(dest + *c, &big_endian_src, UINT32_T_SIZE);
    *c += UINT32_T_SIZE;
}

// Extract BE from packet
void extract_uint32_big_endian(uint32_t *dest, unsigned char *src) {
    uint32_t be_src;
    memcpy(&be_src, src, UINT32_T_SIZE);
    be_src = ntohl(be_src);
    memcpy(dest, &be_src, UINT32_T_SIZE);
}
