#include "host.h"

_Static_assert(MAX_PEERS == MUX_MAX_PEERS, "MAX_PEERS must match MUX_MAX_PEERS");

struct HostPeer {
    int     active;
    char    pubkey[KEY_LEN];
    uint8_t ip_last_octet;
    time_t  added_at;
};

#define STATE_MAGIC "YLS1"

struct HostState {
    char             magic[4];
    char             srv_priv[KEY_LEN];
    uint8_t          kh[SIG_KEY_LEN];
    struct AwgParams params;
};

static int host_state_save(const char *path, const struct HostState *st) {
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    unlink(tmp);

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    int ok = write(fd, st, sizeof(*st)) == (ssize_t)sizeof(*st) && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int host_state_load(const char *path, struct HostState *st) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        uint8_t buf[sizeof(*st) + 1];
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n != (ssize_t)sizeof(*st) || memcmp(buf, STATE_MAGIC, 4) != 0) {
            fprintf(stderr, "[!] %s is damaged. Delete it to create a new bundle.\n", path);
            return -1;
        }
        memcpy(st, buf, sizeof(*st));
        st->srv_priv[KEY_LEN - 1] = '\0';
        return 0;
    }
    if (errno != ENOENT) {
        perror(path);
        return -1;
    }

    char pub[KEY_LEN];
    memset(st, 0, sizeof(*st));
    memcpy(st->magic, STATE_MAGIC, 4);
    if (crypto_generate_keypair(st->srv_priv, pub) != 0) return -1;
    if (crypto_random_bytes(st->kh, sizeof(st->kh)) != 0) return -1;
    awg_params_generate(&st->params);
    if (host_state_save(path, st) != 0) {
        perror(path);
        return -1;
    }
    return 0;
}

static int alloc_peer_slot(const struct HostPeer *peers) {
    int start = (int)(crypto_rand_u32() % MAX_PEERS);
    for (int i = 0; i < MAX_PEERS; i++) {
        int idx = (start + i) % MAX_PEERS;
        if (!peers[idx].active) return idx;
    }
    return -1;
}

static void remove_peer_slot(struct HostPeer *peers, struct HostMux *mux, int slot) {
    os_peer_remove(HOST_IF, peers[slot].pubkey);
    mux_peer_close(mux, slot);
    peers[slot].active = 0;
}

static void cleanup_stale_peers(struct HostPeer *peers, struct HostMux *mux, time_t now) {
    struct OsHandshake hs[MAX_PEERS];
    int n_hs = os_get_handshakes(HOST_IF, hs, MAX_PEERS);

    for (int i = 0; i < MAX_PEERS; i++) {
        if (!peers[i].active) continue;

        time_t last_hs = 0;
        for (int j = 0; j < n_hs; j++) {
            if (strcmp(peers[i].pubkey, hs[j].pubkey) == 0) {
                last_hs = hs[j].ts;
                break;
            }
        }

        int expired = (last_hs == 0 && (now - peers[i].added_at) > PEER_INIT_TIMEOUT_SEC) ||
                      (last_hs > 0  && (now - last_hs) > PEER_IDLE_TIMEOUT_SEC);
        if (expired) {
            printf("[-] Peer timed out: 10.8.0.%u\n", peers[i].ip_last_octet);
            remove_peer_slot(peers, mux, i);
        }
    }
}

static void host_handle_request(struct NatHost *nh, struct HostMux *mux,
                                struct HostPeer *peers, const struct NatPeer *req) {
    const char *pubkey = (const char *)req->payload;
    if (req->payload_len != 44 || !bundle_valid_pubkey(pubkey)) {
        fprintf(stderr, "[!] Ignoring request with malformed pubkey.\n");
        return;
    }

    int slot = -1;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].active && strcmp(peers[i].pubkey, pubkey) == 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) slot = alloc_peer_slot(peers);
    if (slot < 0) {
        cleanup_stale_peers(peers, mux, time(NULL));
        slot = alloc_peer_slot(peers);
    }
    if (slot < 0) {
        fprintf(stderr, "[!] Peer table full, rejecting client.\n");
        return;
    }

    int was_active = peers[slot].active;
    struct sockaddr_in wan_addr;
    memset(&wan_addr, 0, sizeof(wan_addr));
    wan_addr.sin_family = AF_INET;
    wan_addr.sin_addr = req->addr;
    wan_addr.sin_port = htons(req->port);

    uint16_t local_port = 0;
    if (mux_peer_open(mux, slot, &wan_addr, &local_port) != 0) {
        fprintf(stderr, "[!] Failed to allocate local proxy socket.\n");
        return;
    }

    uint8_t octet = (uint8_t)(2 + slot);
    char local_endpoint[32], allowed_ip[32], client_ip[32];
    snprintf(local_endpoint, sizeof(local_endpoint), "127.0.0.1:%u", local_port);
    snprintf(allowed_ip, sizeof(allowed_ip), "10.8.0.%u/32", octet);
    snprintf(client_ip, sizeof(client_ip), "10.8.0.%u/24", octet);

    if (os_peer_add(HOST_IF, pubkey, allowed_ip, local_endpoint) != 0) {
        fprintf(stderr, "[!] Failed to add peer %s\n", pubkey);
        if (!was_active) mux_peer_close(mux, slot);
        return;
    }

    peers[slot].active = 1;
    peers[slot].ip_last_octet = octet;
    peers[slot].added_at = time(NULL);
    snprintf(peers[slot].pubkey, KEY_LEN, "%s", pubkey);

    nathole_host_punch(nh, req);
    nathole_host_reply(nh, req, client_ip, strlen(client_ip) + 1);
    printf("[+] Peer connected: 10.8.0.%u (WAN %s:%u via local %s)\n",
           octet, req->ip, req->port, local_endpoint);
}

static void host_handle_ext_io(struct NatHost *nh, struct HostMux *mux,
                               struct HostPeer *peers) {
    int ext_fd = mux_ext_fd(mux);
    for (int batch = 0; batch < 64; batch++) {
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(ext_fd, mux->rx_buf, sizeof(mux->rx_buf), 0,
                             (struct sockaddr *)&from, &from_len);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) continue;

        if (nathole_same_addr(&from, &nh->med)) {
            struct NatPeer req;
            if (nathole_host_parse_packet(nh, &from, mux->rx_buf, (size_t)n, &req) == 0)
                host_handle_request(nh, mux, peers, &req);
        } else {
            mux_forward_to_awg(mux, &from, mux->rx_buf, (size_t)n);
        }
    }
}

static void host_handle_ctrl_io(int ctrl_sock, struct HostMux *mux, struct HostPeer *peers) {
    for (int batch = 0; batch < 16; batch++) {
        uint8_t octet = 0;
        if (control_recv_disconnect(ctrl_sock, &octet) != 0) break;

        for (int i = 0; i < MAX_PEERS; i++) {
            if (peers[i].active && peers[i].ip_last_octet == octet) {
                remove_peer_slot(peers, mux, i);
                printf("[-] Peer disconnected: 10.8.0.%u\n", octet);
                break;
            }
        }
    }
}

static void host_notify_shutdown(const struct HostPeer *peers) {
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].active) {
            char ip[32];
            snprintf(ip, sizeof(ip), "10.8.0.%u", peers[i].ip_last_octet);
            control_send_disconnect(ip, CONTROL_PORT);
        }
    }
}

int host_run(const char *med_ip, int med_port,
             char *out_b64, size_t b64_len, volatile sig_atomic_t *running) {
    char srv_priv[KEY_LEN], srv_pub[KEY_LEN];
    struct SigKeys keys;
    int km_default = 0;
    node_cfg_t ncfg = {0};

struct HostState st;
if (host_state_load(HOST_STATE, &st) != 0) return -1;
snprintf(srv_priv, sizeof(srv_priv), "%s", st.srv_priv);
if (crypto_public_from_private(srv_priv, srv_pub) != 0) return -1;

    if (sig_load_mediator_key(keys.km, &km_default) != 0) {
        fprintf(stderr, "[!] %s must be exactly 64 hex characters.\n", SIG_ENV_KEY);
        return -1;
    }
memcpy(keys.kh, st.kh, sizeof(keys.kh));
    if (km_default)
        fprintf(stderr, "[!] Using the built-in mediator key (it is public). "
                        "For a private mediator set %s (64 hex) here and on the mediator.\n",
                SIG_ENV_KEY);

  struct AwgParams srv_params = st.params;  

    os_tunnel_down(HOST_CONF);
    node_cfg("node.cfg", "PostDown", HOST_IF, &ncfg);

    int awg_local_port = os_find_free_udp_port(AWG_LOCAL_PORT, PORT, CONTROL_PORT);
    if (awg_local_port <= 0) {
        fprintf(stderr, "[!] Failed to find free local UDP port for AWG.\n");
        return -1;
    }

    if (config_generate_host(HOST_CONF, srv_priv, awg_local_port, CONTROL_PORT,
                             NULL, NULL, &srv_params, NULL) != 0) {
        return -1;
    }

    if (out_b64 && b64_len) {
        if (bundle_encode(med_ip, med_port, srv_pub, &keys, &srv_params,
                          out_b64, b64_len) != 0)
            return -1;
        bundle_print(out_b64);
    }

    struct HostMux *mux = calloc(1, sizeof(*mux));
    if (!mux) return -1;

    if (mux_init(mux, PORT, awg_local_port, &srv_params) != 0) {
        perror("mux: bind external port failed");
        free(mux);
        return -1;
    }

    if (os_tunnel_up(HOST_CONF) != 0) {
        fprintf(stderr, "[!] Failed to bring up host tunnel (%s).\n", HOST_CONF);
        mux_close(mux);
        free(mux);
        return -1;
    }
    node_cfg("node.cfg", "PostUp", HOST_IF, &ncfg);

    struct NatHost nh;
    if (nathole_host_init(&nh, mux_ext_fd(mux), med_ip, med_port, &keys, PORT) != 0) {
        mux_close(mux);
        free(mux);
        os_tunnel_down(HOST_CONF);
        return -1;
    }

    int ctrl_sock = control_create_socket(CONTROL_PORT);

    struct HostPeer peers[MAX_PEERS];
    memset(peers, 0, sizeof(peers));

    printf("[*] Host PubKey: %s\n"
           "[*] Single external UDP port: %d -> AWG local port 127.0.0.1:%d (%s)\n"
           "[*] Mediator: %s:%d (signaling is encrypted; the join secret is inside the connection string)\n",
           srv_pub, PORT, awg_local_port, HOST_IF, med_ip, med_port);
    printf("[*] Ready for peers. Press Ctrl+C to stop.\n");

    time_t last_gc = time(NULL);

unsigned long long traffic_max = 0;
    if (ncfg.traffic_limit[0] && strcmp(ncfg.traffic_limit, "all") != 0) {
        char *end = NULL;
        traffic_max = strtoull(ncfg.traffic_limit, &end, 10);
        if (end && *end) {
            switch (toupper((unsigned char)*end)) {
                case 'K': traffic_max *= 1024ULL; break;
                case 'M': traffic_max *= 1024ULL * 1024ULL; break;
                case 'G': traffic_max *= 1024ULL * 1024ULL * 1024ULL; break;
                case 'T': traffic_max *= 1024ULL * 1024ULL * 1024ULL * 1024ULL; break;
            }
        }
    }
    time_t last_traffic_check = 0;

    unsigned long long used_before = 0, used = 0;
    FILE *sf = fopen("./traffic.state", "r");
    if (sf) {
        if (fscanf(sf, "%llu", &used_before) != 1) used_before = 0;
        fclose(sf);
    }
    used = used_before;

    while (*running) {
        time_t now = time(NULL);
        nathole_host_tick(&nh);
        if (now - last_gc >= 30) {
            cleanup_stale_peers(peers, mux, now);
            last_gc = now;
        }

        struct pollfd pfds[2 + MAX_PEERS];
        int slot_map[2 + MAX_PEERS];
        int base = 0;

        pfds[base].fd = mux_ext_fd(mux);
        pfds[base].events = POLLIN;
        pfds[base].revents = 0;
        slot_map[base] = -1;
        base++;

        if (traffic_max > 0 && now != last_traffic_check) {
            last_traffic_check = now;
            unsigned long long rx = 0, tx = 0;
            char p[256];
            FILE *tf;
            snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/rx_bytes", HOST_IF);
            if ((tf = fopen(p, "r"))) { if (fscanf(tf, "%llu", &rx) != 1) rx = 0; fclose(tf); }
            snprintf(p, sizeof(p), "/sys/class/net/%s/statistics/tx_bytes", HOST_IF);
            if ((tf = fopen(p, "r"))) { if (fscanf(tf, "%llu", &tx) != 1) tx = 0; fclose(tf); }

            if (used_before + rx + tx > used) used = used_before + rx + tx;
            if (now % 10 == 0 && (sf = fopen("./traffic.state", "w"))) {
                fprintf(sf, "%llu\n", used);
                fclose(sf);
            }

            if (used >= traffic_max) {
                printf("[!] Traffic limit reached (%s), shutting down.\n", ncfg.traffic_limit);
                *running = 0;
                break;
            }
        }
        int ctrl_idx = -1;
        if (ctrl_sock >= 0) {
            ctrl_idx = base;
            pfds[base].fd = ctrl_sock;
            pfds[base].events = POLLIN;
            pfds[base].revents = 0;
            slot_map[base] = -1;
            base++;
        }

        int peer_nfds = mux_fill_pollfds(mux, &pfds[base], &slot_map[base],
                                         (int)(sizeof(pfds) / sizeof(pfds[0])) - base);
        int nfds = base + peer_nfds;

        int r = poll(pfds, (nfds_t)nfds, 1000);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) continue;

        if (pfds[0].revents & (POLLIN | POLLERR))
            host_handle_ext_io(&nh, mux, peers);

        if (ctrl_idx >= 0 && (pfds[ctrl_idx].revents & (POLLIN | POLLERR)))
            host_handle_ctrl_io(ctrl_sock, mux, peers);

        for (int i = base; i < nfds; i++) {
            if (pfds[i].revents & (POLLIN | POLLERR))
                mux_forward_to_wan(mux, slot_map[i]);
        }
    }

    if (traffic_max > 0 && (sf = fopen("./traffic.state", "w"))) {
        fprintf(sf, "%llu\n", used);
        fclose(sf);
    }

    host_notify_shutdown(peers);
    if (ctrl_sock >= 0) close(ctrl_sock);
    nathole_host_close(&nh);
    mux_close(mux);
    free(mux);
    os_tunnel_down(HOST_CONF);
    node_cfg("node.cfg", "PostDown", HOST_IF, &ncfg);
    return 0;
}
