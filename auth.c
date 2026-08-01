

#include "auth.h"
#include "cipher.h"
#include "helpers.h"
#include "mystring.h"
#include "packet.h"
#include <stdint.h> // uint32_t
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int send_service_req(ssh_session *s) {
    // Payload
    unsigned char payload[256];
    uint32_t c = 0;
    uint8_t t = 5;

    payload[c] = t;
    c += sizeof(t);

    write_ssh_string(payload, (unsigned char *)"ssh-userauth", 12, &c);

    // Build body and packet
    uint32_t packet_size;
    unsigned char *packet = NULL;
    build_cipher_pkt(payload, c, &packet, &packet_size, s);
    if (packet == NULL) {
        return 1;
    }
    write(s->fd, packet, packet_size);
    free(packet);

    return 0;
}

static int read_service_accept(ssh_session *s) {

    unsigned char pkt[512];
    read_cipher_pkt(pkt, 512, s);
    return 0;
}

static int build_usr_auth_req(ssh_session *s, uint32_t attempt) {

    // Payload
    /*
    [type = 50] 1 byte [ssh - string:username] 4 +
    [len][juannio] [ssh - string:"ssh-connection"] 4 +
    [len]["ssh-connection"] [ssh - string:"none"] 4 +
    [len]["none"]
        */
    unsigned char payload[256];
    uint32_t c = 0;

    uint8_t t = 50;
    payload[c] = t;
    c += sizeof(t);
    write_ssh_string(payload, (unsigned char *)"juannio", 7, &c);
    write_ssh_string(payload, (unsigned char *)"ssh-connection", 14, &c);

    if (attempt > 1) {
        write_ssh_string(payload, (unsigned char *)"password", 8, &c);
        payload[c] = 0x00;
        c += 1;
        // Gotta read psw from input
        write_ssh_string(payload, (unsigned char *)"789juaneduardo", 14, &c);
    } else {
        write_ssh_string(payload, (unsigned char *)"none", 4, &c);
    }

    // Cipher and send
    uint32_t pkt_size;
    unsigned char *pkt = NULL;
    build_cipher_pkt(payload, c, &pkt, &pkt_size, s);
    write(s->fd, pkt, pkt_size);
    free(pkt);
    // read resp
    unsigned char resp[512];
    ssize_t n = read_cipher_pkt(resp, 512, s);
    // printf("User auth attempt no.: %u\n", attempt);
    // print_hex(resp, n);
    return 0;
}

int service_req(ssh_session *s) {
    // Send service req
    int service_req_res = send_service_req(s);
    if (service_req_res > 0) {
        return service_req_res;
    }
    read_service_accept(s);
    // Read service accept
    return 0;
}

int user_auth_req(ssh_session *s) {
    // First attempt we send "none" and server
    // returns USERAUTH_FAILURE with allowed method list,
    // second attempt we send password
    build_usr_auth_req(s, 1);
    build_usr_auth_req(s, 2);
    return 0;
}