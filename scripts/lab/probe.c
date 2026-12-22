// Two laboratory ELF builds, one wire protocol. No input-controlled destination.
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int early;

static void address(struct sockaddr_storage *out, int family, int source, int port) {
    if (family == AF_INET) {
        struct sockaddr_in *v = (void *)out;
        v->sin_family = AF_INET;
        v->sin_port = htons(port);
        inet_pton(family, source ? "192.0.2.1" : "192.0.2.2", &v->sin_addr);
    } else {
        struct sockaddr_in6 *v = (void *)out;
        v->sin6_family = AF_INET6;
        v->sin6_port = htons(port);
        inet_pton(family, source ? "2001:db8:21::1" : "2001:db8:21::2", &v->sin6_addr);
    }
}

// argv: mode, run, family, transport, helper, port:hex-payload(s).
static void attempt(char **args, int index, const char *stage) {
    int af = !strcmp(args[3], "4") ? AF_INET : AF_INET6;
    int tcp = !strcmp(args[4], "tcp");
    int port = tcp ? 24001 : (!strcmp(args[4], "dns") ? 53 : 24002);
    // In particular no logging, waits or test-harness callback before the first socket.
    int fd = socket(af, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    int error = fd < 0 ? errno : 0;
    int result = fd;
    const char *op = "socket";
    char *arg = args[index];
    int sport = atoi(arg);
    if (fd >= 0) {
        struct sockaddr_storage src = {0}, dst = {0};
        socklen_t size = af == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        address(&src, af, 1, sport);
        address(&dst, af, 0, port);
        char *hex = strchr(arg, ':');
        unsigned char bytes[128];
        if (!hex || strlen(++hex) > 2 * sizeof(bytes) || strlen(hex) % 2) _exit(10);
        size_t n = strlen(hex) / 2;
        for (size_t i = 0; i < n; i++)
            if (sscanf(hex + 2 * i, "%2hhx", &bytes[i]) != 1) _exit(11);
        op = "bind";
        result = bind(fd, (struct sockaddr *)&src, size);
        if (!result && tcp) {
            op = "connect";
            result = connect(fd, (struct sockaddr *)&dst, size);
        }
        if (!result) {
            op = "sendto";
            result = sendto(fd, bytes, n, MSG_NOSIGNAL,
                            tcp ? NULL : (struct sockaddr *)&dst, tcp ? 0 : size);
        }
        if (result < 0) error = errno;
        close(fd);
    }
    dprintf(1, "started %s %s %d %d %s attempt %d %s %s %s result %s %d %d\n",
            PROGRAM, args[2], getpid(), getppid(), stage, sport, args[1], args[3], args[4],
            op, result, error);
    // Hold the task for independent /proc inspection after the operation.
    char ack;
    if (read(0, &ack, 1) != 1 || ack != '+') _exit(12);
    dprintf(1, "complete %d\n", sport);
}

__attribute__((constructor)) static void first(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc == 7 && !strcmp(argv[1], "early")) {
        early = 1;
        attempt(argv, 6, "constructor");
    }
}

int main(int argc, char **argv) {
    if (early) return 0;
    if (argc != 7 && argc != 9) return 13;
    const char *mode = argv[1];
    int live = !strcmp(mode, "live");
    if (live) {
        if (argc != 9) return 14;
        attempt(argv, 6, "main");
        attempt(argv, 7, "retry");
    }
    if (live || !strcmp(mode, "fork") || !strcmp(mode, "exec") || !strcmp(mode, "orphan")) {
        pid_t parent = getpid();
        pid_t child = fork();
        if (child < 0) return 15;
        if (child) {
            if (!strcmp(mode, "orphan")) _exit(0);
            int status;
            return waitpid(child, &status, 0) != child || status != 0;
        }
        if (!strcmp(mode, "orphan"))
            while (getppid() == parent) usleep(100);
        if (!strcmp(mode, "exec")) {
            argv[0] = argv[5];
            argv[1] = "helper";
            execv(argv[0], argv);
            _exit(16);
        }
        attempt(argv, live ? 8 : 6, "child");
    } else {
        attempt(argv, 6, "main");
    }
    return 0;
}
