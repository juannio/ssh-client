
#include "crypto.h"
#include "helpers.h"
#include "packet.h"
#include <arpa/inet.h>
#include <sodium.h> // crypto_*, randombytes_buf
#include <string.h> // memcpy
#include <unistd.h>

static int unpack_ed25519_blob(const ssh_string *blob, const unsigned char **out,
                               uint32_t *out_len) {
    uint32_t c = 0;
    uint32_t type_len;
    memcpy(&type_len, blob->data + c, sizeof(uint32_t));
    type_len = ntohl(type_len);
    c += sizeof(uint32_t);
    c += type_len;

    uint32_t data_len;
    memcpy(&data_len, blob->data + c, sizeof(uint32_t));
    data_len = ntohl(data_len);
    c += sizeof(uint32_t);
    *out = blob->data + c;
    *out_len = data_len;
    return 0;
}

static void derive_key(ssh_session *s, char letter, unsigned char *out, uint32_t out_len) {
    unsigned char buf[512];
    uint32_t c = 0;
    // K
    write_mpint(buf, s->shared_secret, sizeof(s->shared_secret), &c);
    // H
    memcpy(buf + c, s->exchange_hash, sizeof(s->exchange_hash));
    c += sizeof(s->exchange_hash);
    buf[c] = letter;
    c += sizeof(letter);
    memcpy(buf + c, s->session_id, sizeof(s->session_id));
    c += sizeof(s->session_id);

    // Create hash and save it
    unsigned char hash[32];
    crypto_hash_sha256(hash, buf, c);
    memcpy(out, hash, out_len);
}

void generate_keypair(unsigned char *public_key, unsigned char *private_key) {
    randombytes_buf(private_key, crypto_scalarmult_curve25519_BYTES);
    crypto_scalarmult_curve25519_base(public_key, private_key);
    // print_hex(public_key, crypto_scalarmult_curve25519_BYTES);
    printf("\n");
}

int compute_exchange_hash(ssh_session *session) {
    unsigned char hash_input[8192];
    uint32_t c = 0;

    // Concatenate hash input
    write_ssh_string(hash_input, session->client_banner.data, session->client_banner.len, &c);
    write_ssh_string(hash_input, session->srv_banner.data, session->srv_banner.len, &c);
    write_ssh_string(hash_input, session->client_kexinit.payload, session->client_kexinit.len, &c);
    write_ssh_string(hash_input, session->srv_kexinit.payload, session->srv_kexinit.len, &c);
    write_ssh_string(hash_input, session->host_key.data, session->host_key.len, &c);
    write_ssh_string(hash_input, session->client_public, sizeof(session->client_public), &c);
    write_ssh_string(hash_input, session->server_public, sizeof(session->server_public), &c);

    write_mpint(hash_input, session->shared_secret, sizeof(session->shared_secret), &c);

    // Create hash
    // H = session->exchange_hash
    crypto_hash_sha256(session->exchange_hash, hash_input, c);
    // Save H into session id
    memcpy(session->session_id, session->exchange_hash, sizeof(session->exchange_hash));

    return 0;
}

int verify_srv_sign(ssh_session *session) {
    // Extract host_key and signature keys
    const unsigned char *pubkey;
    uint32_t pubkey_len;
    unpack_ed25519_blob(&session->host_key, &pubkey, &pubkey_len);

    const unsigned char *sig;
    uint32_t sig_len;
    unpack_ed25519_blob(&session->signature, &sig, &sig_len);

    // Verify server sign
    int r = crypto_sign_verify_detached(sig, session->exchange_hash, 32, pubkey);
    printf("verify: %d\n", r);
    return r;
}

int derive_keys(ssh_session *session) {
    // Derive keys
    derive_key(session, 'A', session->iv_c2s, sizeof(session->iv_c2s));
    derive_key(session, 'B', session->iv_s2c, sizeof(session->iv_s2c));
    derive_key(session, 'C', session->enc_key_c2s, sizeof(session->enc_key_c2s));
    derive_key(session, 'D', session->enc_key_s2c, sizeof(session->enc_key_s2c));

    return 0;
}

int service_request(ssh_session *s) {
    // Payload
    unsigned char payload[256];
    uint32_t c = 0;
    uint8_t type = 5;

    payload[c] = type;
    c += sizeof(type);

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