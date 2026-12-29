#include "config.h"

int node_cfg(const char *path, const char *action, const char *iface, node_cfg_t *cfg) {
    cfg->speed_limit[0] = '\0';

    char fullpath[4096];
    if (!strchr(path, '/')) {
        ssize_t n = readlink("/proc/self/exe", fullpath, sizeof(fullpath) - 1);
        if (n > 0) {
            fullpath[n] = '\0';
            char *slash = strrchr(fullpath, '/');
            size_t plen = strlen(path);
            if (slash && (size_t)(slash + 1 - fullpath) + plen < sizeof(fullpath)) {
                memcpy(slash + 1, path, plen + 1);
                path = fullpath;
            }
        }
    }

    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }

    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        char *key = line;
        while (isspace((unsigned char)*key)) key++;

        char *eq = strchr(key, '=');
        if (!eq || *key == '#') continue;

        *eq = '\0';
        char *end = eq;
        while (end > key && isspace((unsigned char)end[-1])) *--end = '\0';

        char *val = eq + 1;
        while (isspace((unsigned char)*val)) val++;
        end = val + strlen(val);
        while (end > val && isspace((unsigned char)end[-1])) *--end = '\0';

        if (strcmp(key, "traffic_limit") == 0) {
            snprintf(cfg->traffic_limit, sizeof(cfg->traffic_limit), "%s", val);
        } else if (strcmp(key, "speed_limit") == 0) {
            snprintf(cfg->speed_limit, sizeof(cfg->speed_limit), "%s", val);
        } else if (strcmp(key, action) == 0) {
            char cmd[4096], *d = cmd;
            for (const char *s = val; *s; ) {
                if (s[0] == '%' && s[1] == 'i') {
                    d += sprintf(d, "%s", iface);
                    s += 2;
                } else {
                    *d++ = *s++;
                }
            }
            *d = '\0';
            if (system(cmd) != 0) {
                fprintf(stderr, "cmd failed: %s\n", cmd);
            }
        }
    }

    fclose(f);

    char tc_cmd[1024];
    if (strcmp(action, "PostDown") == 0 || strcmp(cfg->speed_limit, "all") == 0) {
        snprintf(tc_cmd, sizeof(tc_cmd),
            "tc qdisc del dev %s root 2>/dev/null; "
            "tc qdisc del dev %s ingress 2>/dev/null; "
            "tc qdisc del dev ifb0 root 2>/dev/null",
            iface, iface);
        if (system(tc_cmd) < 0) {}
    } else if (strcmp(action, "PostUp") == 0 && cfg->speed_limit[0]) {
        snprintf(tc_cmd, sizeof(tc_cmd),
            "tc qdisc del dev %s clsact 2>/dev/null; "
            "tc qdisc del dev %s ingress 2>/dev/null; "
            "tc qdisc replace dev %s root tbf rate %s burst 64k latency 100ms && "
            "modprobe ifb numifbs=1 && "
            "ip link set dev ifb0 up && "
            "tc qdisc add dev %s handle ffff: ingress && "
            "tc filter add dev %s parent ffff: protocol all matchall action mirred egress redirect dev ifb0 && "
            "tc qdisc replace dev ifb0 root tbf rate %s burst 64k latency 100ms",
            iface, iface, iface, cfg->speed_limit, iface, iface, cfg->speed_limit);
        if (system(tc_cmd) != 0) {
            fprintf(stderr, "tc failed\n");
        }
    }

    return 0;
}


int config_rand_keepalive(int lo, int hi) {
    return (int)crypto_rand_range((uint32_t)lo, (uint32_t)hi);
}

static void format_endpoint(char *buf, size_t len, const char *ip, int port) {
    if (strchr(ip, ':') != NULL && ip[0] != '[')
        snprintf(buf, len, "[%s]:%d", ip, port);
    else
        snprintf(buf, len, "%s:%d", ip, port);
}

static int extract_last_octet(const char *ip, char *out, size_t len) {
    if (!ip || len < 4) return 0;
    const char *dot = strrchr(ip, '.');
    if (!dot || !dot[1]) return 0;

    size_t i = 0;
    const char *p = dot + 1;
    while (p[i] && p[i] != '/') {
        if (p[i] < '0' || p[i] > '9' || i >= 3 || i + 1 >= len)
            return 0;
        out[i] = p[i];
        i++;
    }
    if (i == 0) return 0;
    out[i] = '\0';
    return 1;
}

int config_generate_host(const char *conf_path, const char *srv_priv,
                         int listen_port, int control_port,
                         const char *cli_pub, const char *cli_ip,
                         const struct AwgParams *params, const char *cli_endpoint) {
    char iface[64];
    os_get_default_interface(iface, sizeof(iface));

    FILE *f = os_open_private(conf_path);
    if (!f) return -1;

    fprintf(f,
            "[Interface]\n"
            "Address = 10.8.0.1/24, fd00:8::1/64\n"
            "ListenPort = %d\n"
            "PrivateKey = %s\n",
            listen_port, srv_priv);
    awg_params_write(f, params);

    if (cli_pub && cli_pub[0] && cli_ip && cli_ip[0]) {
        if (strchr(cli_ip, ':') != NULL) {
            fprintf(f, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", cli_pub, cli_ip);
        } else {
            char peer_ip[32];
            char last_octet[8];
            bundle_strip_mask(peer_ip, cli_ip, sizeof(peer_ip));
            if (extract_last_octet(peer_ip, last_octet, sizeof(last_octet))) {
                fprintf(f,
                        "\n[Peer]\n"
                        "PublicKey = %s\n"
                        "AllowedIPs = %s/32, fd00:8::%s/128\n",
                        cli_pub, peer_ip, last_octet);
            } else {
                fprintf(f, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", cli_pub, peer_ip);
            }
        }
        if (cli_endpoint && cli_endpoint[0])
            fprintf(f, "Endpoint = %s\nPersistentKeepalive = %d\n", cli_endpoint,
                    config_rand_keepalive(10, 16));
    }

    return fclose(f) == 0 ? 0 : -1;
}

int config_generate_client(const char *conf_path, const char *cli_priv,
                           int listen_port, const char *srv_pub,
                           const char *assigned_ip, const char *srv_endpoint,
                           const struct AwgParams *params) {
    FILE *f = os_open_private(conf_path);
    if (!f) return -1;

    char last_octet[8];
    if (assigned_ip && strchr(assigned_ip, ':') == NULL &&
        extract_last_octet(assigned_ip, last_octet, sizeof(last_octet))) {
        fprintf(f,
                "[Interface]\n"
                "Address = %s, fd00:8::%s/64\n"
                "PrivateKey = %s\n"
                "ListenPort = %d\n",
                assigned_ip, last_octet, cli_priv, listen_port);
    } else {
        fprintf(f,
                "[Interface]\n"
                "Address = %s\n"
                "PrivateKey = %s\n"
                "ListenPort = %d\n",
                assigned_ip, cli_priv, listen_port);
    }

    awg_params_write(f, params);
    fprintf(f,
            "\n[Peer]\n"
            "PublicKey = %s\n"
            "Endpoint = %s\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "PersistentKeepalive = %d\n",
            srv_pub, srv_endpoint, config_rand_keepalive(10, 16));

    return fclose(f) == 0 ? 0 : -1;
}

int config_build_android_uapi(const char *cli_priv, int listen_port,
                              const char *srv_pub, const char *assigned_ip,
                              const char *host_ip, uint16_t host_port,
                              const struct AwgParams *params,
                              struct AndroidTunnelConfig *out_cfg) {
    if (!cli_priv || !srv_pub || !assigned_ip || !host_ip || !params || !out_cfg)
        return -1;

    char priv_hex[65], pub_hex[65];
    crypto_b64_to_hex(cli_priv, priv_hex, sizeof(priv_hex));
    crypto_b64_to_hex(srv_pub, pub_hex, sizeof(pub_hex));

    char endpoint[128];
    format_endpoint(endpoint, sizeof(endpoint), host_ip, (int)host_port);

    snprintf(out_cfg->assigned_ip, sizeof(out_cfg->assigned_ip), "%s", assigned_ip);
    int n = snprintf(out_cfg->uapi_config, sizeof(out_cfg->uapi_config),
                     "private_key=%s\n"
                     "listen_port=%d\n"
                     "jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\n"
                     "h1=%u\nh2=%u\nh3=%u\nh4=%u\n"
                     "public_key=%s\n"
                     "endpoint=%s\n"
                     "allowed_ip=0.0.0.0/0\n"
                     "allowed_ip=::/0\n"
                     "persistent_keepalive_interval=%d\n",
                     priv_hex, listen_port,
                     params->jc, params->jmin, params->jmax,
                     params->s1, params->s2,
                     params->h1, params->h2, params->h3, params->h4,
                     pub_hex, endpoint, config_rand_keepalive(10, 16));
    return (n > 0 && (size_t)n < sizeof(out_cfg->uapi_config)) ? 0 : -1;
}
