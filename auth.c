

#include "auth.h"
#include "cipher.h"
#include "packet.h"
#include <stdint.h> // uint32_t
#include <stdlib.h>
#include <unistd.h>

static int send_service_request(ssh_session *s) {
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

int service_request(ssh_session *s) {
    // Send service request
    int service_req_res = send_service_request(s);
    if (service_req_res > 0) {
        return service_req_res;
    }
    read_service_accept(s);
    // Read service accept
    return 0;
}