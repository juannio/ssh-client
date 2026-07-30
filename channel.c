
#include "channel.h"
#include "helpers.h"
#include "mystring.h"
#include "packet.h"
#include <arpa/inet.h>
#include <stdint.h> // uint32_t
#include <stdlib.h>
#include <string.h> // memcpy
#include <unistd.h> // read, write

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

int channel_open(ssh_session *s) {
    // Build payload
    build_channel_open_req(s);

    // Read response
    unsigned char pkt[1048];
    ssize_t n = read_cipher_pkt(pkt, 1048, s);
    print_hex(pkt, n);

    // TODO: After auth accept from server, send and recv messages with server are async,
    // this means server can send any packet whenever it needs to, so we cannot expect
    // to get the immediate response after we send our packets (server can send any packet anytime
    // from now on). We need to create a component: Dispatcher, a loop component that constantly
    // checks the streams in FD filtering the needed packets reading the **type** value on them.

    return 0;
}
