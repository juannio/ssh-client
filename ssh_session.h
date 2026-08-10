#ifndef SSH_SESSION_H
#define SSH_SESSION_H

#include <stdint.h>

typedef struct {
    unsigned char data[512];
    uint32_t len;
} ssh_string;

typedef struct {
    unsigned char payload[2048];
    uint32_t len;
} kexinit_payload;

typedef struct {
    int fd;

    unsigned char username[32];
    unsigned char host[12];

    unsigned char session_id[32];
    ssh_string client_banner;
    ssh_string srv_banner;

    kexinit_payload client_kexinit;
    kexinit_payload srv_kexinit;

    unsigned char client_private[32];
    unsigned char client_public[32];

    unsigned char server_public[32];

    ssh_string host_key;
    ssh_string signature;

    unsigned char shared_secret[32];
    unsigned char exchange_hash[32];

    unsigned char enc_key_c2s[32];
    unsigned char enc_key_s2c[32];
    unsigned char iv_c2s[12];
    unsigned char iv_s2c[12];

    uint32_t srv_ch_id;
} ssh_session;

#endif