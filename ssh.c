#include <arpa/inet.h>
#include <netinet/in.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "crypto.h"
#include "helpers.h"
#include "kex.h"
#include "mystring.h"
#include "net.h"
#include "ssh_session.h"

int main(void) {

    ssh_session s;
    memset(&s, 0, sizeof(s));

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
    /*     printf("server_public:  ");
        print_hex(s.server_public, 32);
        printf("shared_secret:  ");
        print_hex(s.shared_secret, 32);

        printf("%u\n", s.srv_kexinit.len);
        print_hex(s.srv_kexinit.payload, s.srv_kexinit.len); */
    printf("%u\n", s.srv_banner.len);
    printf("%u\n", s.client_banner.len);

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
    build_new_keys_packet(&s);

    close(s.fd);
    return 0;
}