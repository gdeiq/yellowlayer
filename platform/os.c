#define _DEFAULT_SOURCE

#include "platform/os.h"
#include "crypto.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__ANDROID__) || (defined(__ANDROID_API__) && __ANDROID_API__ >= 24)
#include <ifaddrs.h>
#define HAVE_IFADDRS 1
#endif

static void redirect_devnull(void) {
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        close(devnull);
    }
}

FILE *os_open_private(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); return NULL; }
    return f;
}

int os_get_default_interface(char *iface, size_t max_len) {
#ifdef HAVE_IFADDRS
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s >= 0) {
        struct sockaddr_in dst = {0}, local = {0};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(53);
        inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);

        socklen_t len = sizeof(local);
        if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) == 0 &&
            getsockname(s, (struct sockaddr *)&local, &len) == 0) {
            struct ifaddrs *ifap = NULL;
            if (getifaddrs(&ifap) == 0) {
                for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
                    if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
                    struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
                    if (sa->sin_addr.s_addr == local.sin_addr.s_addr) {
                        snprintf(iface, max_len, "%s", ifa->ifa_name);
                        freeifaddrs(ifap);
                        close(s);
                        return 0;
                    }
                }
                freeifaddrs(ifap);
            }
        }
        close(s);
    }
#endif

#if defined(__FreeBSD__)
    snprintf(iface, max_len, "em0");
#elif defined(__ANDROID__)
    snprintf(iface, max_len, "wlan0");
#else
    snprintf(iface, max_len, "eth0");
#endif
    return -1;
}


int os_run_awg_quick(const char *action, const char *target) {
#ifdef __ANDROID__
    if (geteuid() != 0) {
        fprintf(stderr, "[!] Android non-root: use VpnService with '%s'.\n", target);
        return -1;
    }
#endif
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (strcmp(action, "down") == 0) {
            redirect_devnull();
        }
        execlp("awg-quick", "awg-quick", action, target, (char *)NULL);
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int os_tunnel_up(const char *conf_path)   { return os_run_awg_quick("up", conf_path); }
int os_tunnel_down(const char *conf_path) { return os_run_awg_quick("down", conf_path); }

static int run_awg_cmd(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execvp("awg", argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int os_peer_add(const char *iface, const char *pubkey,
                const char *allowed_ip, const char *endpoint) {
    if (endpoint && endpoint[0]) {
        char ka[16];
        snprintf(ka, sizeof(ka), "%u", crypto_rand_range(10, 16));
        char *const argv[] = {
            "awg", "set", (char *)iface,
            "peer", (char *)pubkey,
            "allowed-ips", (char *)allowed_ip,
            "endpoint", (char *)endpoint,
            "persistent-keepalive", ka,
            NULL
        };
        return run_awg_cmd(argv);
    }
    char *const argv[] = {
        "awg", "set", (char *)iface,
        "peer", (char *)pubkey,
        "allowed-ips", (char *)allowed_ip,
        NULL
    };
    return run_awg_cmd(argv);
}

int os_peer_remove(const char *iface, const char *pubkey) {
    char *const argv[] = {
        "awg", "set", (char *)iface,
        "peer", (char *)pubkey,
        "remove",
        NULL
    };
    return run_awg_cmd(argv);
}

int os_get_handshakes(const char *iface, struct OsHandshake *out, int max_out) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "awg show %s latest-handshakes 2>/dev/null", iface);
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;

    int count = 0;
    long long ts = 0;
    while (count < max_out && fscanf(fp, "%47s %lld", out[count].pubkey, &ts) == 2) {
        out[count].ts = (time_t)ts;
        count++;
    }
    pclose(fp);
    return count;
}

int os_find_free_udp_port(int preferred_port, int avoid1, int avoid2) {
    if (preferred_port > 0 && preferred_port <= 65535 &&
        preferred_port != avoid1 && preferred_port != avoid2) {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s >= 0) {
            struct sockaddr_in a;
            memset(&a, 0, sizeof(a));
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_ANY);
            a.sin_port = htons((uint16_t)preferred_port);
            int rc = bind(s, (struct sockaddr *)&a, sizeof(a));
            close(s);
            if (rc == 0) return preferred_port;
        }
    }

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = 0;
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) {
        close(s);
        return -1;
    }

    socklen_t len = sizeof(a);
    int port = -1;
    if (getsockname(s, (struct sockaddr *)&a, &len) == 0) {
        port = (int)ntohs(a.sin_port);
    }
    close(s);
    return port;
}
