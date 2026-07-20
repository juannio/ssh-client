#include "kex.h"

#include <arpa/inet.h> // htonl, ntohl
#include <sodium.h>    // crypto_*, randombytes_buf
#include <stdio.h>     // printf, fprintf
#include <stdlib.h>    // malloc, free
#include <string.h>    // memcpy
#include <unistd.h>    // read, write

#include "crypto.h"   // write_ssh_sessiontring
#include "helpers.h"  // print_hex
#include "mystring.h" // my_strlen, line_len
#include "net.h"      // write_ssh_sessiontring
#include "packet.h"   // write_ssh_sessiontring

int exchange_banners(ssh_session *s) {
    // Create buffer to store the stream response
    char rcv_banner[64];
    ssize_t n =
        read_stream_into_buffer(s->fd, (unsigned char *)rcv_banner, sizeof(rcv_banner),
                                "Received banner"); // Read the stream in the FD, write it to buf
    if (n <= 0) {
        return n;
    }
    ssize_t clean_banner_len = line_len(rcv_banner, (size_t)n);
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

    uint32_t recv_pkt_len;
    ssize_t n = read_stream_into_buffer(
        s->fd, (unsigned char *)&recv_pkt_len, sizeof(recv_pkt_len),
        "Received kexinit pkt len"); // Read the stream in the FD, write it to buf
    if (n < 4) {
        return 1;
    }

#ifdef DEBUG
    unsigned char *bytes = (unsigned char *)&recv_pkt_len;
    printf("%02X %02X %02X %02X\n", bytes[0], bytes[1], ((unsigned char *)&recv_pkt_len)[2],
           bytes[3]);
#endif

    // little endian fixed
    // Now we have te first 4 bytes, that indicates an 32 bit integer of the remaining data len
    // uint32_t already converts bytes to int
    uint32_t fixed_pckt_buf = ntohl(recv_pkt_len);
#ifdef DEBUG
    unsigned char *fixed_bytes = (unsigned char *)&fixed_pckt_buf;
    printf("%02X %02X %02X %02X\n", ((unsigned char *)&fixed_pckt_buf)[0], *(fixed_bytes + 1),
           ((unsigned char *)&fixed_pckt_buf)[2], ((unsigned char *)&fixed_pckt_buf)[3]);
    printf("%u\n", fixed_pckt_buf);
#endif

    // **Read what is remaining from KEXINIT
    uint32_t nn = 0;
    // Read the network stream into pkt_body
    unsigned char pkt_body[2048];

    // ASK
    while (nn < fixed_pckt_buf) {
        nn = read(s->fd, pkt_body + nn, fixed_pckt_buf - nn);
        if (nn <= 0) {
            perror("KEXINIT READ");
            return 1;
        }
    }

    // Start c at first name list position.
    // Read each name list.
    uint32_t c = 18;
    const int NAME_LISTS_QTY = 10;
    for (int i = 0; i < NAME_LISTS_QTY; i++) {
        int exit = parse_name_list(pkt_body, &c, nn);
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

static unsigned char *build_send_kexinit_pkt(uint32_t *buffer_size, ssh_session *s) {

    // ***KEXINIT props:
    // pkt_len                                (4 bytes)
    // padding_len                               (1 byte)
    // message_type = 20                            (1 byte)
    // cookie                                       (16 bytes)
    // name-lists[10] (each one:   [ [---pkt_len(4 bytes)---][---ASCII---] ])
    // first_kex_pkt_follows                     (1 byte)
    // reserved                                     (4 bytes)
    // padding

    uint32_t prop_pkt_len = 0;
    uint8_t prop_padding_len;
    const uint8_t PROP_MESSAGE_TYPE = 20;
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
    prop_pkt_len += sizeof(prop_padding_len);
    prop_pkt_len += sizeof(PROP_MESSAGE_TYPE);
    prop_pkt_len += my_strlen(PROP_COOKIES);
    prop_pkt_len += 5; // BYTES from first_kex_pkt_follows and reserver
    const int NAME_LISTS_QTY = 10;
    for (int i = 0; i < NAME_LISTS_QTY; i++) {
        prop_pkt_len += get_name_list_total_len(prop_name_lists[i]);
    }

    // Calculate real padding bytes at the end of the pkt
    calculate_pckt_pad(prop_pkt_len, &prop_padding_len);
    prop_pkt_len += prop_padding_len;

    // At this point, we have the complete KEXINIT body len
    uint32_t kexinit_buffer_size = prop_pkt_len + sizeof(prop_pkt_len);
    unsigned char *kexinit_buffer = malloc(kexinit_buffer_size);
    if (kexinit_buffer == NULL) {
        perror("Error: local kexinit buffer allocation");
        return NULL;
    }

    //****** BUILD KEXINIT *******
    uint32_t c = 0;

    // pkt len (4 bytes)
    prop_pkt_len = htonl(prop_pkt_len);
    memcpy(kexinit_buffer + c, &prop_pkt_len, sizeof(prop_pkt_len));
    c += sizeof(prop_pkt_len);

    // Padding (1 byte)
    memcpy(kexinit_buffer + c, &prop_padding_len, sizeof(prop_padding_len));
    c += sizeof(prop_padding_len);

    // message_type (1 byte). Here starts the payload
    uint32_t payload_init_offset = c;
    memcpy(kexinit_buffer + c, &PROP_MESSAGE_TYPE, sizeof(PROP_MESSAGE_TYPE));
    c += sizeof(PROP_MESSAGE_TYPE);

    // cookies (16 bytes)
    memcpy(kexinit_buffer + c, PROP_COOKIES, my_strlen(PROP_COOKIES));
    c += my_strlen(PROP_COOKIES);

    // Name lists. [-----4 bytes- len -----][---Name list content---]
    for (int i = 0; i < NAME_LISTS_QTY; i++) {
        uint32_t name_list_len = (uint32_t)my_strlen(prop_name_lists[i]);
        uint32_t big_endian_nl_len = htonl(name_list_len);
        memcpy(kexinit_buffer + c, &big_endian_nl_len, sizeof(uint32_t));
        c += sizeof(uint32_t);
        memcpy(kexinit_buffer + c, prop_name_lists[i], name_list_len);
        c += name_list_len;
    }

    // first_kex_pkt_follows (1 byte) + reserved (4 bytes)
    uint8_t prop_first_kex_pkt_follows = 0;
    uint32_t prop_reserved = 0;
    memcpy(kexinit_buffer + c, &prop_first_kex_pkt_follows, sizeof(prop_first_kex_pkt_follows));
    c += sizeof(prop_first_kex_pkt_follows);
    memcpy(kexinit_buffer + c, &prop_reserved, sizeof(prop_reserved));
    c += sizeof(prop_reserved);
    // Here ends the payload
    uint32_t payload_end_offset = c;

    // Final padding bytes
    write_random_bytes(kexinit_buffer, prop_padding_len, &c);

    // Write payload to ssh_session to save it
    uint32_t payload_size = payload_end_offset - payload_init_offset;
    memcpy(s->client_kexinit.payload, kexinit_buffer + payload_init_offset, payload_size);
    s->client_kexinit.len = payload_size;

    // return buffer
    *buffer_size = kexinit_buffer_size;
    return kexinit_buffer;
}

static unsigned char *build_kex_ecdh_init(unsigned char *client_public, uint32_t *buffer_size) {
    // printf("ADDR RECV: %p\n", client_public);
    //  Calculate kex_ecdh size
    uint32_t kex_ecdh_total_len = 0;
    uint32_t prop_pkt_len = 0;
    uint8_t prop_padding_len;
    const uint8_t prop_MESSAGE_TYPE = 30;
    uint32_t prop_key_len = crypto_scalarmult_curve25519_BYTES;

    prop_pkt_len +=
        sizeof(prop_padding_len) + sizeof(prop_MESSAGE_TYPE) + sizeof(prop_key_len) + prop_key_len;

    calculate_pckt_pad(prop_pkt_len, &prop_padding_len);
    prop_pkt_len += prop_padding_len;
    kex_ecdh_total_len = prop_pkt_len + sizeof(prop_pkt_len);

    // Build kex_ecdh
    uint32_t kex_ecdh_buf_size = kex_ecdh_total_len;
    unsigned char *kex_ecdh_buf = malloc(kex_ecdh_buf_size);
    if (kex_ecdh_buf == NULL) {
        perror("Error: kex_ecdh buffer allocation");
        return NULL;
    }
    uint32_t c = 0;

    prop_pkt_len = htonl(prop_pkt_len);
    memcpy(kex_ecdh_buf + c, &prop_pkt_len, sizeof(prop_pkt_len));
    c += sizeof(prop_pkt_len);

    memcpy(kex_ecdh_buf + c, &prop_padding_len, sizeof(prop_padding_len));
    c += sizeof(prop_padding_len);

    memcpy(kex_ecdh_buf + c, &prop_MESSAGE_TYPE, sizeof(prop_MESSAGE_TYPE));
    c += sizeof(prop_MESSAGE_TYPE);

    prop_key_len = htonl(prop_key_len);
    memcpy(kex_ecdh_buf + c, &prop_key_len, sizeof(prop_key_len));
    c += sizeof(prop_key_len);

    memcpy(kex_ecdh_buf + c, client_public, crypto_scalarmult_curve25519_BYTES);
    c += crypto_scalarmult_curve25519_BYTES;

    // Final padding bytes
    write_random_bytes(kex_ecdh_buf, prop_padding_len, &c);

    *buffer_size = kex_ecdh_buf_size;
    return kex_ecdh_buf;
}

static int read_kex_ecdh_reply(unsigned char *kex_ecdh_buffer, ssize_t n, ssh_session *s) {
    uint32_t prop_pkt_len = 0;
    uint8_t prop_padding_len = 0;
    uint8_t prop_MESSAGE_TYPE = 0;
    uint32_t c = 0;

    memcpy(&prop_pkt_len, kex_ecdh_buffer + c, sizeof(prop_pkt_len));
    prop_pkt_len = ntohl(prop_pkt_len);
    c += sizeof(prop_pkt_len);

    memcpy(&prop_padding_len, kex_ecdh_buffer + c, sizeof(prop_padding_len));
    c += sizeof(prop_padding_len);

    memcpy(&prop_MESSAGE_TYPE, kex_ecdh_buffer + c, sizeof(prop_MESSAGE_TYPE));
    c += sizeof(prop_MESSAGE_TYPE);

    // host_key: [len][host_key]
    uint32_t prop_host_key_len = 0;
    memcpy(&prop_host_key_len, kex_ecdh_buffer + c, sizeof(prop_host_key_len));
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

    memcpy(s->host_key.data, kex_ecdh_buffer + c, prop_host_key_len);
    c += prop_host_key_len;

    // server_public_key: [len][server_public_key]
    uint32_t prop_srv_public_key_len = 0;
    memcpy(&prop_srv_public_key_len, kex_ecdh_buffer + c, sizeof(prop_srv_public_key_len));
    prop_srv_public_key_len = ntohl(prop_srv_public_key_len);
    c += sizeof(prop_srv_public_key_len);

    if (prop_srv_public_key_len != crypto_scalarmult_curve25519_BYTES) {
        fprintf(stderr, "KEX_ECDH: public key too long\n");
        return 1;
    }

    memcpy(s->server_public, kex_ecdh_buffer + c, prop_srv_public_key_len);
    c += prop_srv_public_key_len;
    // printf("current offset: %u\n",c);

    // signature: [len][signature]
    uint32_t prop_signature_len = 0;
    memcpy(&prop_signature_len, kex_ecdh_buffer + c, sizeof(prop_signature_len));
    prop_signature_len = ntohl(prop_signature_len);
    c += sizeof(prop_signature_len);

    if (prop_signature_len > sizeof(s->signature.data)) {
        fprintf(stderr, "KEX_ECDH: signature too long\n");
        return 1;
    }
    s->signature.len = prop_signature_len;
    memcpy(s->signature.data, kex_ecdh_buffer + c, prop_signature_len);

    return 0;
}

int exchange_kexinit(ssh_session *s) {
    // Read KEXINIT
    int n = read_recv_kexinit(s);
    if (n > 0) {
        return n;
    }
    // Build KEXINIT, same format
    uint32_t send_kexinit_buffer_size;
    unsigned char *send_kexinit_buffer = build_send_kexinit_pkt(&send_kexinit_buffer_size, s);
    if (send_kexinit_buffer == NULL) {
        return 1;
    }
    // Write KEXINIT to socket
    write(s->fd, send_kexinit_buffer, send_kexinit_buffer_size);
    free(send_kexinit_buffer);
    return 0;
}

int exchange_kex_ecdh(ssh_session *s) {
    // Key exchange
    generate_keypair(s->client_public, s->client_private);

    // Build and send kex_ecdh_init
    uint32_t kex_ecdh_init_buffer_size;
    // printf("ADDR SEND: %p\n", s.client_public);
    unsigned char *kex_ecdh_init_buffer =
        build_kex_ecdh_init(s->client_public, &kex_ecdh_init_buffer_size);
    if (kex_ecdh_init_buffer == NULL) {
        return 1;
    }

    // Print built kex_ecdh_init
    // print_hex(kex_ecdh_init_buffer, kex_ecdh_init_buffer_size);

    write(s->fd, kex_ecdh_init_buffer, kex_ecdh_init_buffer_size);
    free(kex_ecdh_init_buffer);

    // Read kex_ecdh reply
    unsigned char kex_ecdh_reply[4096];
    ssize_t n = read_stream_into_buffer(s->fd, kex_ecdh_reply, sizeof(kex_ecdh_reply), NULL);
    printf("ecdh reply read: %zd bytes\n", n);
    read_kex_ecdh_reply(kex_ecdh_reply, n, s);
    if (n <= 0) {
        return 1;
    }
    // Print what we saved in struct from reply
    // print_hex(s.server_public, sizeof(s.server_public));

    return 0;
}

int build_new_keys_packet(ssh_session *s) {

    // Buld pkt
    uint32_t total_pkt_size;
    uint32_t pkt_len;
    uint8_t t = 21;                                           // payload
    uint8_t pad_len;                                          // N bytes
    uint32_t sub_pkt_total_len = sizeof(pad_len) + sizeof(t); // Calculate those N bytes
    calculate_pckt_pad(sub_pkt_total_len, &pad_len);

    pkt_len = sub_pkt_total_len + pad_len;
    printf("total: %u\n", pkt_len);

    total_pkt_size = pkt_len + sizeof(total_pkt_size);
    unsigned char *buf = malloc(total_pkt_size);
    uint32_t c = 0;

    uint32_t pkt_len_htonl = htonl(pkt_len);
    memcpy(buf + c, &pkt_len_htonl, sizeof(pkt_len_htonl));
    c += sizeof(pkt_len_htonl);

    memcpy(buf + c, &pad_len, sizeof(pad_len));
    c += sizeof(pad_len);

    memcpy(buf + c, &t, sizeof(t));
    c += sizeof(t);

    // Final padding bytes
    write_random_bytes(buf, pad_len, &c);
    write(s->fd, buf, total_pkt_size);

    uint32_t resp_len;
    ssize_t n = read_stream_into_buffer(s->fd, (unsigned char *)&resp_len, sizeof(uint32_t), NULL);
    printf("read returned: %zd\n", n);
    if (n > 0) {
        printf("resp_len (raw bytes): ");
        print_hex((unsigned char *)&resp_len, 4);
        printf("resp_len (ntohl): %u\n", ntohl(resp_len));
    }
    free(buf);
    return 0;
}