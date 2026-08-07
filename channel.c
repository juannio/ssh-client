
#include "channel.h"
#include "cipher.h"
#include "helpers.h"
#include "mystring.h"
#include "packet.h"
#include "ssh_message.h"
#include <arpa/inet.h>
#include <stdint.h> // uint32_t
#include <stdio.h>
#include <stdlib.h>
#include <string.h> // memcpy
#include <unistd.h> // read, write

#define UINT32_T_SIZE 4
#define UINT8_T_SIZE 1

static void build_channel_open_req(ssh_session *s) {
    // Build payload

    char *ch_type = "session";
    uint32_t sender_ch = 0;
    uint32_t init_window_size = 0x100000; // 1MB
    uint32_t max_pkt_size = 0x4000;       // 16KB

    unsigned char payload[128];
    uint32_t c = 0;

    payload[c] = SSH_MSG_CHANNEL_OPEN;
    c += SSH_MSG_TYPE_SIZE;

    write_ssh_string(payload, (unsigned char *)ch_type, my_strlen(ch_type), &c);

    sender_ch = htonl(sender_ch);
    memcpy(payload + c, &sender_ch, sizeof(sender_ch));
    c += sizeof(sender_ch);

    init_window_size = htonl(init_window_size);
    memcpy(payload + c, &init_window_size, sizeof(init_window_size));
    c += sizeof(init_window_size);

    max_pkt_size = htonl(max_pkt_size);
    memcpy(payload + c, &max_pkt_size, sizeof(max_pkt_size));
    c += sizeof(max_pkt_size);

    // Cipher and send
    send_cipher_packet(payload, c, s);
}

static void read_channel_open_confirmation(ssh_session *s) {
    uint32_t pkt_len = 1048;
    unsigned char pkt[pkt_len];

    // TODO: After auth accept from server, send and recv messages with server are async,
    // this means server can send any packet whenever it needs to, so we cannot expect
    // to get the immediate response after we send our packets (server can send any packet anytime
    // from now on). We need to create a component: Dispatcher, a loop component that constantly
    // checks the streams in FD filtering the needed packets reading the **type** value on them.

    ssize_t n = read_message_type(pkt, pkt_len, SSH_MSG_CHANNEL_OPEN_CONFIRMATION, s);
    if (n < 0)
        fprintf(stderr, "MESSAGE TYPE ERR\n");
    // print_hex(pkt, n);

    // On server CHANNEL_OPEN_CONFIRMATION response, Payload[6]
    // contains server channel Id.

    // Save it as big endian
    memcpy(&s->srv_ch_id, &pkt[6], UINT32_T_SIZE);
}

static void get_ch_req_header(unsigned char *payload, uint32_t *c, uint8_t msg_t, uint32_t ch,
                              char *req_name, uint8_t want_reply) {

    payload[*c] = msg_t;
    *c += UINT8_T_SIZE;

    memcpy(payload + *c, &ch, UINT32_T_SIZE);
    *c += UINT32_T_SIZE;

    write_ssh_string(payload, (unsigned char *)req_name, (uint32_t)my_strlen(req_name), c);

    payload[*c] = want_reply;
    *c += UINT8_T_SIZE;
}

int req_pty(ssh_session *s) {

    //. PAYLOAD pty-req

    // Tell srv that must return SSH_MSG_CHANNEL_SUCCESS
    uint8_t want_reply = 0x01; // true
    uint32_t msg_t = SSH_MSG_CHANNEL_REQUEST;
    unsigned char payload[128];
    uint32_t c = 0;

    // Payload header
    get_ch_req_header(payload, &c, msg_t, s->srv_ch_id, "pty-req", want_reply);

    // Rest of the payload for pty-req
    write_ssh_string(payload, (unsigned char *)"xterm-256color", 14, &c);

    //. CIPHER AND SEND
    send_cipher_packet(payload, c, s);

    // Read response
    unsigned char ch_success[512];
    ssize_t n = read_message_type(ch_success, 512, SSH_MSG_CHANNEL_SUCCESS, s);
    return 0;
}

int req_shell(ssh_session *s) {

    //. PAYLOAD pty-req

    // Tell srv that must return SSH_MSG_CHANNEL_SUCCESS
    uint8_t want_reply = 0x01; // true
    uint32_t msg_t = SSH_MSG_CHANNEL_REQUEST;
    unsigned char payload[128];
    uint32_t c = 0;

    // Payload header
    get_ch_req_header(payload, &c, msg_t, s->srv_ch_id, "shell", want_reply);

    //. CIPHER AND SEND
    send_cipher_packet(payload, c, s);

    // Read response
    unsigned char ch_success[512];
    ssize_t n = read_message_type(ch_success, 512, SSH_MSG_CHANNEL_SUCCESS, s);
    return 0;
}

int channel_open(ssh_session *s) {

    // TODO
    // This is pretty straight: one command, executed, response back.
    // This gonna be an interactive session, need to implement pty request,
    // request a shell, terminal in raw-mode, event loop for interactivity.

    // Channel open handshake
    // Request
    build_channel_open_req(s);

    // response (confirmation)
    read_channel_open_confirmation(s);

    // Request PTY
    req_pty(s);

    // Request Shell
    req_shell(s);

    // read resp
    /* unsigned char ch_success[512];
    ssize_t n = read_message_type(ch_success, 512, SSH_MSG_CHANNEL_SUCCESS, s);

    unsigned char ch_data[512];
    ssize_t nn = read_message_type(ch_data, 512, SSH_MSG_CHANNEL_DATA, s);

    unsigned char eof[512];
    ssize_t nnn = read_message_type(eof, 512, SSH_MSG_CHANNEL_EOF, s);
 */
    return 0;
}
