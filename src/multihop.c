#define _DEFAULT_SOURCE

#include "client.h"
#include "multihop.h"

#include <ctype.h>
#include <netdb.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_HOPS 5
#define BASE_MTU 1420
#define HOP_OVERHEAD 80

struct Hop {
    char spec[2048];
    char iface[16];
    char conf[32];
    char endpoint_ip[INET_ADDRSTRLEN];
    int  is_bundle;
    int  up;
    int  routed;
};

static int run(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int route_dev(const char *family, const char *dst, const char *dev) {
    char *const argv[] = { "ip", (char *)family, "route", "replace",
                           (char *)dst, "dev", (char *)dev, NULL };
    return run(argv);
}

static int route_physical(const char *ip) {
    char cmd[128], line[512] = {0}, via[64] = {0}, dev[32] = {0};
    snprintf(cmd, sizeof(cmd), "ip -4 route get %s", ip); /* ip is numeric */
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    char *got = fgets(line, sizeof(line), p);
    pclose(p);
    if (!got) return -1;

    char *v = strstr(line, " via "), *d = strstr(line, " dev ");
    if (v) sscanf(v + 5, "%63s", via);
    if (d) sscanf(d + 5, "%31s", dev);
    if (!dev[0]) return -1;

    char dst[64];
    snprintf(dst, sizeof(dst), "%s/32", ip);
    if (!via[0]) return route_dev("-4", dst, dev);
    char *const argv[] = { "ip", "-4", "route", "replace", dst,
                           "via", via, "dev", dev, NULL };
    return run(argv);
}

static char *trim(char *s) {
    while (isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
    return s;
}

static int resolve_ipv4(const char *host, char *out, size_t len) {
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0) return -1;
    struct sockaddr_in *a = (struct sockaddr_in *)res->ai_addr;
    const char *r = inet_ntop(AF_INET, &a->sin_addr, out, (socklen_t)len);
    freeaddrinfo(res);
    return r ? 0 : -1;
}

static int write_hop_conf(const char *src, struct Hop *h, int max_mtu) {
    static const char *drop[] = { "DNS", "Table", "MTU", "PreUp", "PostUp",
                                  "PreDown", "PostDown", "SaveConfig", "FwMark" };
    FILE *in = fopen(src, "r");
    if (!in) { perror(src); return -1; }

    char *body = NULL, *line = NULL;
    size_t body_len = 0, cap = 0;
    FILE *mem = open_memstream(&body, &body_len);
    if (!mem) { fclose(in); return -1; }

    int mtu = max_mtu, peers = 0, full = 0, rc = 0;
    while (rc == 0 && getline(&line, &cap, in) >= 0) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *s = trim(line);
        if (!*s) continue;

        if (*s == '[') {
            if (strcasecmp(s, "[Peer]") == 0) peers++;
            fprintf(mem, "%s\n", s);
            continue;
        }
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = trim(s), *val = trim(eq + 1);

        if (strcasecmp(key, "MTU") == 0) {
            int m = atoi(val);
            if (m >= 576 && m < mtu) mtu = m;
        }
        int skip = 0;
        for (size_t i = 0; i < sizeof(drop) / sizeof(drop[0]); i++)
            if (strcasecmp(key, drop[i]) == 0) skip = 1;
        if (skip) continue;

        if (strcasecmp(key, "Address") == 0) {
            char *save = NULL;
            for (char *a = strtok_r(val, ",", &save); a; a = strtok_r(NULL, ",", &save)) {
                a = trim(a);
                char *slash = strchr(a, '/');
                if (slash) *slash = '\0';
                fprintf(mem, "Address = %s/%d\n", a, strchr(a, ':') ? 128 : 32);
            }
        } else if (strcasecmp(key, "Endpoint") == 0) {
            char *colon = strrchr(val, ':');
            if (!colon || val[0] == '[') { rc = -1; continue; }
            *colon = '\0';
            if (resolve_ipv4(val, h->endpoint_ip, sizeof(h->endpoint_ip)) != 0) rc = -1;
            else fprintf(mem, "Endpoint = %s:%d\n", h->endpoint_ip, atoi(colon + 1));
        } else {
            if (strcasecmp(key, "AllowedIPs") == 0 && strstr(val, "0.0.0.0/0")) full = 1;
            fprintf(mem, "%s = %s\n", key, val);
        }
    }
    free(line);
    fclose(in);
    fclose(mem);

    if (rc != 0 || peers != 1 || !full || !h->endpoint_ip[0]) {
        fprintf(stderr, "[!] %s: need one [Peer] with an IPv4 Endpoint and "
                        "AllowedIPs = 0.0.0.0/0\n", h->iface);
        rc = -1;
    } else {
        FILE *out = os_open_private(h->conf);
        char *iface_end = strstr(body, "[Interface]");
        if (!out || !iface_end) {
            rc = -1;
        } else {
            iface_end += strlen("[Interface]");
            fwrite(body, 1, (size_t)(iface_end - body), out);
            fprintf(out, "\nTable = off\nMTU = %d%s", mtu, iface_end);
        }
        if (out && fclose(out) != 0) rc = -1;
    }
    free(body);
    return rc == 0 ? mtu : -1;
}

static int hop_up(struct Hop *hops, int i, int max_mtu) {
    struct Hop *h = &hops[i];
    const char *src = h->spec;
    char tmp[32];

    printf("\n[*] Hop %d (%s)\n", i + 1, h->is_bundle ? "bundle" : h->spec);

    if (h->is_bundle) {
        char med_ip[64], pub[KEY_LEN];
        int med_port = 0;
        struct SigKeys keys;
        struct AwgParams params;
        if (bundle_decode(h->spec, med_ip, sizeof(med_ip), &med_port,
                          pub, &keys, &params) != 0) {
            fprintf(stderr, "[!] Invalid connection string.\n");
            return -1;
        }
        for (int j = 0; j < i; j++)
            if (strcmp(med_ip, hops[j].endpoint_ip) == 0) {
                fprintf(stderr, "[!] Mediator of hop %d has the same IP as hop %d. "
                                "Use a mediator on another IP.\n", i + 1, j + 1);
                return -1;
            }

        struct ClientSession s;
        if (client_negotiate(h->spec, &s) != 0) return -1;
        char endpoint[64];
        snprintf(endpoint, sizeof(endpoint), "%s:%u", s.host_ip, s.host_port);
        snprintf(tmp, sizeof(tmp), "./%s.tmp", h->iface);
        if (config_generate_client(tmp, s.cli_priv, s.local_port, s.srv_pub,
                                   s.assigned_ip, endpoint, &s.params) != 0)
            return -1;
        src = tmp;
    }

    int mtu = write_hop_conf(src, h, max_mtu);
    if (h->is_bundle) unlink(src);
    if (mtu < 0) return -1;

    for (int j = 0; j < i; j++)
        if (strcmp(h->endpoint_ip, hops[j].endpoint_ip) == 0) {
            fprintf(stderr, "[!] Hops %d and %d have the same IP.\n", j + 1, i + 1);
            return -1;
        }

    char dst[64];
    snprintf(dst, sizeof(dst), "%s/32", h->endpoint_ip);
    if ((i == 0 ? route_physical(h->endpoint_ip)
                : route_dev("-4", dst, hops[i - 1].iface)) != 0) {
        fprintf(stderr, "[!] Cannot add a route to hop %d.\n", i + 1);
        return -1;
    }
    h->routed = 1;

    if (os_tunnel_up(h->conf) != 0) return -1;
    h->up = 1;

    if (route_dev("-4", "0.0.0.0/1", h->iface) != 0 ||
        route_dev("-4", "128.0.0.0/1", h->iface) != 0)
        return -1;
    /* Fails harmlessly when IPv6 is off. */
    route_dev("-6", "::/1", h->iface);
    route_dev("-6", "8000::/1", h->iface);
    return mtu;
}

static void hops_down(struct Hop *hops, int n) {
    for (int i = n - 1; i >= 0; i--) {
        struct Hop *h = &hops[i];
        if (h->up) {
            if (h->is_bundle && route_dev("-4", "10.8.0.1/32", h->iface) == 0) {
                control_send_disconnect("10.8.0.1", CONTROL_PORT);
                usleep(200000);
            }
            os_tunnel_down(h->conf);
        }
        if (h->routed) {
            char dst[64];
            snprintf(dst, sizeof(dst), "%s/32", h->endpoint_ip);
            char *const argv[] = { "ip", "-4", "route", "del", dst, NULL };
            run(argv);
    }
        unlink(h->conf);
    }
}

static int add_hop(struct Hop *hops, int *n, const char *spec) {
    if (*n >= MAX_HOPS || strlen(spec) >= sizeof(hops[0].spec)) {
        fprintf(stderr, "[!] Too many hops (max %d) or hop too long.\n", MAX_HOPS);
        return -1;
    }
    struct Hop *h = &hops[*n];
    size_t len = strlen(spec);
    snprintf(h->spec, sizeof(h->spec), "%s", spec);
    snprintf(h->iface, sizeof(h->iface), "ylhop%d", *n);
    snprintf(h->conf, sizeof(h->conf), "./ylhop%d.conf", *n);
    h->is_bundle = !(len > 5 && strcmp(spec + len - 5, ".conf") == 0);
    (*n)++;
    return 0;
}

static int add_from_file(struct Hop *hops, int *n, const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }
    char line[2048];
    int rc = 0;
    while (rc == 0 && fgets(line, sizeof(line), f)) {
        char *s = trim(line);
        if (*s && *s != '#') rc = add_hop(hops, n, s);
    }
    fclose(f);
    return rc;
}

int multihop_run(int argc, char *argv[], volatile sig_atomic_t *running) {
    static struct Hop hops[MAX_HOPS];
    int n = 0;

    for (int i = 0; i < argc; i++) {
        int rc = argv[i][0] == '@' ? add_from_file(hops, &n, argv[i] + 1)
                                   : add_hop(hops, &n, argv[i]);
        if (rc != 0) return -1;
    }
    if (n == 0) return -1;

    for (int i = MAX_HOPS - 1; i >= 0; i--) {
        char conf[32];
        snprintf(conf, sizeof(conf), "./ylhop%d.conf", i);
        if (access(conf, F_OK) == 0) os_tunnel_down(conf);
    }

    int mtu = BASE_MTU + HOP_OVERHEAD;
    for (int i = 0; i < n && *running; i++) {
        mtu = hop_up(hops, i, mtu - HOP_OVERHEAD);
        if (mtu < 0) {
            fprintf(stderr, "[!] Hop %d failed, removing the chain.\n", i + 1);
            hops_down(hops, n);
            return -1;
        }
    }

    if (*running) {
        printf("\n[+] Chain of %d hop(s) is up. Press Ctrl+C to disconnect...\n", n);
        client_idle_loop(running);
    }
    printf("\n[*] Shutting down the chain...\n");
    hops_down(hops, n);
    return 0;
}
