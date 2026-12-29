#ifndef HOST_H
#define HOST_H

#define _POSIX_C_SOURCE 200809L
#define PEER_INIT_TIMEOUT_SEC 90
#define PEER_IDLE_TIMEOUT_SEC 300


#include "protocols/amneziawg/awg_params.h"
#include "bundle.h"
#include "config.h"
#include "control.h"
#include "common.h"
#include "crypto.h"
#include "mux.h"
#include "nathole/nathole.h"
#include "platform/os.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include <signal.h>
#include <stddef.h>
#include <fcntl.h>

int host_run(const char *med_ip, int med_port,
             char *out_b64, size_t b64_len, volatile sig_atomic_t *running);

#endif
