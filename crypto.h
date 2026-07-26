
#ifndef CRYPTO_H
#define CRYPTO_H

#include "ssh_session.h"
#include <stdint.h> // uint32_t

int compute_exchange_hash(ssh_session *session);
void generate_keypair(unsigned char *public_key, unsigned char *private_key);
int verify_srv_sign(ssh_session *session);
int derive_keys(ssh_session *session);
int service_request(ssh_session *session);

#endif