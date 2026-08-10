#include <arpa/inet.h>
#include <netinet/in.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "auth.h"
#include "channel.h"
#include "crypto.h"
#include "helpers.h"
#include "kex.h"
#include "mystring.h"
#include "net.h"
#include "packet.h"
#include "ssh_session.h"

int main(int argc, char **argv) {

    ssh_session s;
    memset(&s, 0, sizeof(s));

    if (argc < 2) {
        fprintf(stderr, "usage: ssh user@host\n");
        return 1;
    }

    char *at = strchr(argv[1], '@');

    if (at == NULL) {
        fprintf(stderr, "usage: ssh user@host\n");
        return 1;
    }

    // TODO validate len
    uint32_t user_len = at - argv[1];
    memcpy(s.username, argv[1], user_len);
    s.username[user_len] = '\0';

    memcpy(s.host, at + 1, my_strlen(at + 1));

    if (sodium_init() < 0) {
        perror("Sodium error");
        return 1;
    }

    // Connect to socket
    int connection_result = connect_to_socket(&s);
    if (connection_result > 0) {
        return connection_result;
    }

    // Exchange banners
    int exchange_banners_result = exchange_banners(&s);
    if (exchange_banners_result > 0) {
        return exchange_banners_result;
    }

    int exchange_kexinit_result = exchange_kexinit(&s);
    if (exchange_kexinit_result > 0) {
        return exchange_kexinit_result;
    }

    int exchange_kex_ecdh_result = exchange_kex_ecdh(&s);
    if (exchange_kex_ecdh_result > 0) {
        return exchange_kex_ecdh_result;
    }

    if (crypto_scalarmult(s.shared_secret, s.client_private, s.server_public) != 0) {
        fprintf(stderr, "scalarmult fauled\n");
        return 1;
    }

    // Buffer -> create string, put string into buffer

    int compute_exchange_hash_res = compute_exchange_hash(&s);
    if (compute_exchange_hash_res > 0) {
        return compute_exchange_hash_res;
    }

    int verify_srv_sign_res = verify_srv_sign(&s);
    if (verify_srv_sign_res > 0) {
        return verify_srv_sign_res;
    }

    int derive_keys_res = derive_keys(&s);
    if (derive_keys_res > 0) {
        return derive_keys_res;
    }

    // NEWKEYS
    int new_keys_res = exchange_new_keys(&s);
    if (new_keys_res > 0) {
        return new_keys_res;
    }

    //. BIDIRECTIONAL ENCRYPTED COMMUNICATION
    // Service request
    service_req(&s);

    // Auth req
    user_auth_req(&s);

    // Channel
    if (channel_open(&s) < 0)
        return -1;

    close(s.fd);
    return 0;
}