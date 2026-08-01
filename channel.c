
#include "channel.h"
#include "helpers.h"
#include "mystring.h"
#include "packet.h"
#include <arpa/inet.h>
#include <stdint.h> // uint32_t
#include <stdio.h>
#include <stdlib.h>
#include <string.h> // memcpy
#include <unistd.h> // read, write

#define UINT32_T_SIZE 4

static void build_channel_open_req(ssh_session *s) {
    // Build payload

    uint8_t t = 90;
    unsigned char *ch_type = "session";
    uint32_t sender_ch = 0;
    uint32_t init_window_size = 0x100000; // 1MB
    uint32_t max_pkt_size = 0x4000;       // 16KB

    unsigned char payload[128];
    uint32_t c = 0;

    payload[c] = t;
    c += sizeof(t);

    write_ssh_string(payload, ch_type, my_strlen((char *)ch_type), &c);

    sender_ch = htonl(sender_ch);
    memcpy(payload + c, &sender_ch, sizeof(sender_ch));
    c += sizeof(sender_ch);

    init_window_size = htonl(init_window_size);
    memcpy(payload + c, &init_window_size, sizeof(init_window_size));
    c += sizeof(init_window_size);

    max_pkt_size = htonl(max_pkt_size);
    memcpy(payload + c, &max_pkt_size, sizeof(max_pkt_size));
    c += sizeof(max_pkt_size);

    print_hex(payload, c);

    // Cipher and send
    unsigned char *pkt = NULL;
    uint32_t pkt_size;
    build_cipher_pkt(payload, c, &pkt, &pkt_size, s);
    write(s->fd, pkt, pkt_size);
    free(pkt);
}

static void read_channel_open_confirmation(ssh_session *s) {
    uint32_t pkt_len = 1048;
    unsigned char pkt[pkt_len];

    // TODO: After auth accept from server, send and recv messages with server are async,
    // this means server can send any packet whenever it needs to, so we cannot expect
    // to get the immediate response after we send our packets (server can send any packet anytime
    // from now on). We need to create a component: Dispatcher, a loop component that constantly
    // checks the streams in FD filtering the needed packets reading the **type** value on them.

    ssize_t n = read_message_type(pkt, pkt_len, 91, s);
    // print_hex(pkt, n);

    // On server CHANNEL_OPEN_CONFIRMATION response, Payload[6]
    // contains server channel Id.

    // Save it as big endian
    memcpy(&s->srv_ch_id, &pkt[6], UINT32_T_SIZE);
}

int build_channel_request(ssh_session *s) {

    //. PAYLOAD
    uint8_t t = 98;

    // Tell srv that must return SSH_MSG_CHANNEL_SUCCESS
    uint8_t want_reply = 0x01; // true

    unsigned char payload[128];
    uint32_t c = 0;

    payload[0] = t;
    c += sizeof(t);

    memcpy(payload + c, &s->srv_ch_id, UINT32_T_SIZE);
    c += UINT32_T_SIZE;

    write_ssh_string(payload, (unsigned char *)"exec", 4, &c);

    payload[c] = want_reply;
    c += sizeof(want_reply);

    write_ssh_string(payload, (unsigned char *)"ls", 2, &c);

    //. CIPHER AND SEND
    unsigned char *pkt = NULL;
    uint32_t pkt_size;
    build_cipher_pkt(payload, c, &pkt, &pkt_size, s);
    write(s->fd, pkt, pkt_size);
    free(pkt);

    return 0;
}

int channel_open(ssh_session *s) {

    // TODO
    // This is pretty straight: one command, executed, response back.
    // This gonna be an interactive session, need to implement pty request,
    // request a shell, terminal in raw-mode, event loop for interactivity.

    // Build payload
    build_channel_open_req(s);

    // CHANNEL_OPEN_CONFIRMATION
    // Read response
    read_channel_open_confirmation(s);

    // CHANNEL_REQUEST
    // Here we ask to exec a command
    build_channel_request(s);

    // read resp
    unsigned char ch_success[512];
    ssize_t n = read_message_type(ch_success, 512, 99, s);

    unsigned char ch_data[512];
    ssize_t nn = read_message_type(ch_data, 512, 94, s);

    unsigned char eof[512];
    ssize_t nnn = read_message_type(eof, 512, 96, s);

    return 0;
}
