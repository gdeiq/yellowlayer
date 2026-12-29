#ifndef CLIENT_H
#define CLIENT_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "bundle.h"
#include "common.h"
#include "config.h"
#include "control.h"
#include "crypto.h"
#include "nathole/nathole.h"
#include "platform/os.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

struct ClientSession {
    char             cli_priv[KEY_LEN];
    char             srv_pub[KEY_LEN];
    char             assigned_ip[32];
    char             host_ip[INET_ADDRSTRLEN];
    uint16_t         host_port;
    uint16_t         local_port;
    struct AwgParams params;
};
int client_negotiate(const char *b64, struct ClientSession *s);
int client_connect_bundle(const char *b64);
void client_idle_loop(volatile sig_atomic_t *running);
int client_prepare_android(const char *b64, struct AndroidTunnelConfig *out_cfg);

#endif
