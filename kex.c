#include "kex.h"

#include <arpa/inet.h> // htonl, ntohl
#include <sodium.h>    // crypto_*, randombytes_buf
#include <stdio.h>     // printf, fprintf
#include <stdlib.h>    // malloc, free
#include <string.h>    // memcpy
#include <unistd.h>    // read, write

#include "crypto.h"      // write_ssh_sessiontring
#include "helpers.h"     // print_hex
#include "mystring.h"    // my_strlen, line_len
#include "net.h"         // write_ssh_sessiontring
#include "packet.h"      // write_ssh_sessiontring
#include "ssh_message.h" // write_ssh_sessiontring

static int parse_name_list(unsigned char *packet_body, uint32_t *c, ssize_t total_read) {
    const int LEN_BYTES = 4;
    // printf("Current name list offset: %u\n", *c);
    unsigned char *name_list = &packet_body[*c];
    uint32_t name_list_len;
    memcpy(&name_list_len, name_list, LEN_BYTES);
    name_list_len = ntohl(name_list_len);
    if (*c + LEN_BYTES + name_list_len > total_read) {
        perror("BAD PACKAGE");
        return 1;
    }
#ifdef DEBUG
    printf("name list len: %u\n", name_list_len + LEN_BYTES);
    write(1, "**", 2);
    write(1, name_list + LEN_BYTES, name_list_len);
    write(1, "\n", 1);
#endif
    *c += name_list_len + LEN_BYTES;
    return 0;
}

static uint32_t get_name_list_total_len(const char *algo) {
    uint32_t name_list_len = (uint32_t)my_strlen(algo);
    return name_list_len + sizeof(name_list_len);
}

int exchange_banners(ssh_session *s) {

    // Read banner from stream
    unsigned char rcv_banner[64];

    ssize_t n = read(s->fd, rcv_banner, 64);
    if (n <= 0) {
        return 1;
    }

    ssize_t clean_banner_len = line_len((char *)rcv_banner, n);
    memcpy(s->srv_banner.data, rcv_banner, clean_banner_len);
    s->srv_banner.len = clean_banner_len;

    // Send our banner
    char *client_banner = "SSH-2.0-MiCliente\r\n";
    // Save banner
    s->client_banner.len = line_len(client_banner, my_strlen(client_banner));
    memcpy(s->client_banner.data, client_banner, s->client_banner.len);
    write(s->fd, client_banner, my_strlen(client_banner));
    return 0;
}

static int read_recv_kexinit(ssh_session *s) {
    // KEXINIT content structure:
    // [pkt_len: 4 bytes] [padding_len: 1 byte] [payload...] [padding]

    // ** First we get the first 4 bytes, that indicate the len of the rest of the data
    // big endian
    /*
    #ifdef DEBUG
        unsigned char *bytes = (unsigned char *)&recv_pkt_len;
        printf("%02X %02X %02X %02X\n", bytes[0], bytes[1], ((unsigned char *)&recv_pkt_len)[2],
               bytes[3]);
        unsigned char *fixed_bytes = (unsigned char *)&fixed_pckt_buf;
        printf("%02X %02X %02X %02X\n", ((unsigned char *)&fixed_pckt_buf)[0], *(fixed_bytes + 1),
               ((unsigned char *)&fixed_pckt_buf)[2], ((unsigned char *)&fixed_pckt_buf)[3]);
        printf("%u\n", fixed_pckt_buf);
    #endif */

    // Read KEXINIT from stream
    unsigned char pkt_body[2048];
    ssize_t n = read_plain_pkt(pkt_body, 2048, s);

    // Start c at first name list position.
    // Read each name list.
    uint32_t c = 18;
    const int NAME_LISTS_QTY = 10;
    for (int i = 0; i < NAME_LISTS_QTY; i++) {
        int exit = parse_name_list(pkt_body, &c, n);
        if (exit > 0) {
            return 1;
        }
    }

    // Move c to first_kex_pkt_follows,reserved bytes
    c += 5;

    // Full payload (message_type, cookie, name-lists,first_kex_pkt_follows,reserved)
    uint32_t payload_init_offset = 1; // Jump padding byte
    uint32_t payload_end_offset = c;

    // Write payload to ssh_session to save it
    uint32_t payload_size = payload_end_offset - payload_init_offset;
    memcpy(s->srv_kexinit.payload, pkt_body + payload_init_offset, payload_size);
    s->srv_kexinit.len = payload_size;

    return 0;
}

static void build_kexinit_pkt(unsigned char **packet, uint32_t *packet_size, ssh_session *s) {

    // ***KEXINIT props:
    // pkt_len                                (4 bytes)
    // padding_len                               (1 byte)
    // message_type = 20                            (1 byte)
    // cookie                                       (16 bytes)
    // name-lists[10] (each one:   [ [---pkt_len(4 bytes)---][---ASCII---] ])
    // first_kex_pkt_follows                     (1 byte)
    // reserved                                     (4 bytes)
    // padding

    const uint8_t PROP_MESSAGE_TYPE = SSH_MSG_KEXINIT;
    const char *PROP_COOKIES = "abcdefghijklmnop";

    char *prop_name_lists[] = {
        "curve25519-sha256",      // kex_algorithms
        "ssh-ed25519",            // server_host_key_algorithms
        "aes256-gcm@openssh.com", // encryption_client_to_server
        "aes256-gcm@openssh.com", // encryption_server_to_client
        "hmac-sha2-256",          // mac_client_to_server
        "hmac-sha2-256",          // mac_server_to_client
        "none",                   // compression_client_to_server
        "none",                   // compression_server_to_client
        "",                       // languages_client_to_server
        ""                        // languages_server_to_client
    };

    // Get pkt len
    uint32_t payload_len = +SSH_MSG_TYPE_SIZE + my_strlen(PROP_COOKIES);
    const int NAME_LISTS_QTY = 10;
    for (int i = 0; i < NAME_LISTS_QTY; i++) {
        payload_len += get_name_list_total_len(prop_name_lists[i]);
    }
    payload_len += 5; // BYTES from first_kex_pkt_follows and reserver

    unsigned char payload[payload_len];
    uint32_t c = 0;

    // message_type (1 byte). Here starts the payload
    uint32_t payload_init_offset = c;
    memcpy(payload + c, &PROP_MESSAGE_TYPE, SSH_MSG_TYPE_SIZE);
    c += SSH_MSG_TYPE_SIZE;

    // cookies (16 bytes)
    memcpy(payload + c, PROP_COOKIES, my_strlen(PROP_COOKIES));
    c += my_strlen(PROP_COOKIES);

    // Name lists. [-----4 bytes- len -----][---Name list content---]
    for (int i = 0; i < NAME_LISTS_QTY; i++) {
        uint32_t name_list_len = (uint32_t)my_strlen(prop_name_lists[i]);
        uint32_t big_endian_nl_len = htonl(name_list_len);
        memcpy(payload + c, &big_endian_nl_len, sizeof(uint32_t));
        c += sizeof(uint32_t);
        memcpy(payload + c, prop_name_lists[i], name_list_len);
        c += name_list_len;
    }

    // first_kex_pkt_follows (1 byte) + reserved (4 bytes)
    uint8_t prop_first_kex_pkt_follows = 0;
    uint32_t prop_reserved = 0;
    memcpy(payload + c, &prop_first_kex_pkt_follows, sizeof(prop_first_kex_pkt_follows));
    c += sizeof(prop_first_kex_pkt_follows);
    memcpy(payload + c, &prop_reserved, sizeof(prop_reserved));
    c += sizeof(prop_reserved);
    uint32_t payload_end_offset = c;

    // Write payload to ssh_session to save it
    uint32_t data_size = payload_end_offset - payload_init_offset;
    memcpy(s->client_kexinit.payload, payload + payload_init_offset, data_size);
    s->client_kexinit.len = data_size;

    // Wrap packet around payload
    build_plain_pkt(payload, payload_len, packet, packet_size);
}

static void build_kex_ecdh_init(unsigned char *client_public, unsigned char **packet,
                                uint32_t *packet_size) {

    // Build payload
    uint32_t prop_key_len = crypto_scalarmult_curve25519_BYTES;

    uint32_t payload_len = SSH_MSG_TYPE_SIZE + sizeof(prop_key_len) + prop_key_len;
    unsigned char payload[payload_len];
    uint32_t c = 0;

    payload[c] = SSH_MSG_KEX_ECDH_INIT;
    c += SSH_MSG_TYPE_SIZE;
    write_ssh_string(payload, client_public, prop_key_len, &c);

    // Wrap packet around payload
    build_plain_pkt(payload, payload_len, packet, packet_size);
}

static int read_kex_ecdh_reply(ssh_session *s) {

    // Read kex_ecdh packet from stream
    unsigned char kex_ecdh_packet[4096];
    ssize_t n = read_plain_pkt(kex_ecdh_packet, 4096, s);

    uint8_t prop_padding_len = 0;
    uint8_t prop_MESSAGE_TYPE = 0;
    uint32_t c = 0;

    memcpy(&prop_padding_len, kex_ecdh_packet + c, sizeof(prop_padding_len));
    c += sizeof(prop_padding_len);

    memcpy(&prop_MESSAGE_TYPE, kex_ecdh_packet + c, sizeof(prop_MESSAGE_TYPE));
    c += sizeof(prop_MESSAGE_TYPE);

    // host_key: [len][host_key]
    uint32_t prop_host_key_len = 0;
    memcpy(&prop_host_key_len, kex_ecdh_packet + c, sizeof(prop_host_key_len));
    prop_host_key_len = ntohl(prop_host_key_len);
    c += sizeof(prop_host_key_len);

    if (prop_host_key_len > sizeof(s->host_key.data)) {
        fprintf(stderr, "KEX_ECDH: host key too long\n");
        return 1;
    }

    if (c + prop_host_key_len > (uint32_t)n) {
        return 1;
    }

    s->host_key.len = prop_host_key_len;

    memcpy(s->host_key.data, kex_ecdh_packet + c, prop_host_key_len);
    c += prop_host_key_len;

    // server_public_key: [len][server_public_key]
    uint32_t prop_srv_public_key_len = 0;
    memcpy(&prop_srv_public_key_len, kex_ecdh_packet + c, sizeof(prop_srv_public_key_len));
    prop_srv_public_key_len = ntohl(prop_srv_public_key_len);
    c += sizeof(prop_srv_public_key_len);

    if (prop_srv_public_key_len != crypto_scalarmult_curve25519_BYTES) {
        fprintf(stderr, "KEX_ECDH: public key too long\n");
        return 1;
    }

    memcpy(s->server_public, kex_ecdh_packet + c, prop_srv_public_key_len);
    c += prop_srv_public_key_len;

    // signature: [len][signature]
    uint32_t prop_signature_len = 0;
    memcpy(&prop_signature_len, kex_ecdh_packet + c, sizeof(prop_signature_len));
    prop_signature_len = ntohl(prop_signature_len);
    c += sizeof(prop_signature_len);

    if (prop_signature_len > sizeof(s->signature.data)) {
        fprintf(stderr, "KEX_ECDH: signature too long\n");
        return 1;
    }
    s->signature.len = prop_signature_len;
    memcpy(s->signature.data, kex_ecdh_packet + c, prop_signature_len);

    return 0;
}

static int build_new_keys_packet(ssh_session *s) {

    // Payload
    uint8_t t = SSH_MSG_NEWKEYS;

    // Wrap packet around payload
    uint32_t packet_size;
    unsigned char *packet = NULL;
    build_plain_pkt((unsigned char *)&t, SSH_MSG_TYPE_SIZE, &packet, &packet_size);
    if (packet == NULL) {
        return 1;
    }
    write(s->fd, packet, packet_size);
    free(packet);
    return 0;
}

int exchange_kexinit(ssh_session *s) {
    // Read KEXINIT
    int n = read_recv_kexinit(s);
    if (n > 0) {
        return n;
    }

    // Build KEXINIT, same format
    uint32_t packet_size;
    unsigned char *packet = NULL;
    build_kexinit_pkt(&packet, &packet_size, s);
    if (packet == NULL) {
        return 1;
    }

    // Write KEXINIT to socket
    write(s->fd, packet, packet_size);
    free(packet);
    return 0;
}

int exchange_kex_ecdh(ssh_session *s) {
    // Key exchange
    generate_keypair(s->client_public, s->client_private);

    // Build and send kex_ecdh_init
    uint32_t packet_size;
    unsigned char *packet = NULL;
    build_kex_ecdh_init(s->client_public, &packet, &packet_size);
    if (packet == NULL) {
        return 1;
    }

    write(s->fd, packet, packet_size);
    free(packet);

    // Read kex_ecdh reply
    read_kex_ecdh_reply(s);

    return 0;
}

int exchange_new_keys(ssh_session *s) {

    // Send new keys
    build_new_keys_packet(s);

    // Read new keys
    unsigned char packet[512];
    ssize_t n = read_plain_pkt(packet, 512, s);
    if (n <= 0) {
        return 1;
    }
    return 0;
}