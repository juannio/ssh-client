
#ifndef AUTH_H
#define AUTH_H

#include "ssh_session.h"

int service_req(ssh_session *session);
int user_auth_req(ssh_session *s);
#endif