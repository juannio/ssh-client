#include "event.h"
#include "cipher.h"
#include "helpers.h"
#include "net.h"
#include "packet.h"
#include "ssh_message.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

#define UINT32_T_SIZE 4

static void handle_socket_ready(ssh_session *s, int *active) {

    unsigned char pkt[MAX_PKT_SIZE];
    ssize_t n;
    n = read_cipher_pkt(pkt, MAX_PKT_SIZE, s);
    if (n < 0) {
        *active = 0;
        return;
    }

    uint8_t t = (uint8_t)pkt[1];

    switch (t) {
    case SSH_MSG_CHANNEL_DATA: {
        uint32_t string_len;
        extract_uint32_big_endian(&string_len, &pkt[6]);
        write(1, &pkt[10], string_len);
        break;
    }
    case SSH_MSG_CHANNEL_CLOSE: {
        *active = 0;
        break;
    }
    case SSH_MSG_CHANNEL_EXTENDED_DATA:
        // Errors
        break;

    default:
        break;
    }
}

static void handle_stdin(ssh_session *s, int *active) {

    unsigned char input[32];
    ssize_t n = read(0, input, 32);
    if (n <= 0) {
        *active = 0;
        return;
    }

    // Channel payload
    unsigned char payload[64];
    uint32_t c = 0;

    payload[c] = SSH_MSG_CHANNEL_DATA;
    c += SSH_MSG_TYPE_SIZE;

    memcpy(payload + c, &s->srv_ch_id, UINT32_T_SIZE);
    c += UINT32_T_SIZE;

    write_ssh_string(payload, input, (uint32_t)n, &c);
    send_cipher_packet(payload, c, s);
}

int run_event(ssh_session *s) {

    struct termios orig;
    struct termios raw;

    // Save original terminal state
    tcgetattr(0, &orig);

    raw = orig;
    cfmakeraw(&raw);
    tcsetattr(0, TCSANOW, &raw);

    // Multiplexing for incoming events
    int active = 1;
    while (active == 1) {
        fd_set readfds;

        FD_ZERO(&readfds);
        FD_SET(0, &readfds);
        FD_SET(s->fd, &readfds);

        int maxfd = (s->fd > 0 ? s->fd : 0) + 1;

        int ready = select(maxfd, &readfds, NULL, NULL, NULL); // sleep
        if (ready < 0) {
            perror("select");
            break;
        }

        if (FD_ISSET(0, &readfds)) { // keyboard
            handle_stdin(s, &active);
        }

        if (FD_ISSET(s->fd, &readfds)) { // socket
            handle_socket_ready(s, &active);
        }
    }

    // Reset to original
    tcsetattr(0, TCSANOW, &orig);
    return 0;
}