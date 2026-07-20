#ifndef KEX_H
#define KEX_H

#include "ssh_session.h"

int exchange_banners(ssh_session *s);
int exchange_kexinit(ssh_session *s);
int exchange_kex_ecdh(ssh_session *s);
int build_new_keys_packet(ssh_session *s);

#endif