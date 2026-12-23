// Pipe-driven laboratory ELF. The only destinations are the two veth peers.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int slots[16];
static struct sockaddr_storage local, remote;
static socklen_t size;
static int family, kind;

static void address(struct sockaddr_storage *out, int source, int port) {
    if (family == AF_INET) {
        struct sockaddr_in *v = (void *)out;
        size = sizeof(*v);
        v->sin_family = family;
        v->sin_port = htons(port);
        inet_pton(family, source ? "192.0.2.1" : "192.0.2.2", &v->sin_addr);
    } else {
        struct sockaddr_in6 *v = (void *)out;
        size = sizeof(*v);
        v->sin6_family = family;
        v->sin6_port = htons(port);
        inet_pton(family, source ? "2001:db8:21::1" : "2001:db8:21::2", &v->sin6_addr);
    }
}

// One connected AF_UNIX test channel per pair. No path or peer from the wire.
static int channel;

static int rights(int *slot, int transmit) {
    char byte = 'F';
    struct iovec iov = {&byte, 1};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.bytes,
                          .msg_controllen = sizeof(control.bytes)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (transmit) {
        if (*slot < 0) _exit(17);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), slot, sizeof(*slot));
        return sendmsg(channel, &msg, 0);
    }
    if (*slot >= 0) _exit(18);
    int n = recvmsg(channel, &msg, MSG_DONTWAIT);
    if (n < 0) return n;
    if (n != 1 || byte != 'F') _exit(19);
    c = CMSG_FIRSTHDR(&msg);
    // A rejected descriptor may still leave a byte of ordinary payload.
    if (!c) return (msg.msg_flags & MSG_CTRUNC) ? -2 : -3;
    if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || CMSG_NXTHDR(&msg, c) ||
        c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len != CMSG_LEN(sizeof(int))) _exit(20);
    memcpy(slot, CMSG_DATA(c), sizeof(*slot));
    return n;
}

static int command(const char *op, int *slot, char *arg) {
    int fd = *slot;
    if (!strcmp(op, "open")) {
        if (fd >= 0) _exit(11);
        return *slot = socket(family, kind, 0);
    }
    if (!strcmp(op, "give")) return rights(slot, 1);
    if (!strcmp(op, "take")) return rights(slot, 0);
    if (!strcmp(op, "dup")) return *slot = dup(slots[0]);
    if (fd < 0) _exit(12);
    if (!strcmp(op, "bind")) {
        address(&local, 1, atoi(arg));
        return bind(fd, (void *)&local, size);
    }
    if (!strcmp(op, "connect")) return connect(fd, (void *)&remote, size);
    if (!strcmp(op, "close")) {
        *slot = -1;
        return close(fd);
    }
    size_t n = strlen(arg);
    arg[n++] = '\n';
    if (!strcmp(op, "sendto")) return sendto(fd, arg, n, 0, (void *)&remote, size);
    if (!strcmp(op, "send")) return send(fd, arg, n, 0);
    if (!strcmp(op, "write")) return write(fd, arg, n);
    if (!strcmp(op, "sendmsg")) {
        struct iovec iov = {arg, n};
        struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
        return sendmsg(fd, &msg, 0);
    }
    _exit(13);
}

int main(int argc, char **argv) {
    if ((argc != 4 && argc != 5 && argc != 6) || getuid() != 61001 || getgid() != 61001) return 10;
    family = !strcmp(argv[2], "4") ? AF_INET : AF_INET6;
    kind = !strcmp(argv[3], "tcp") ? SOCK_STREAM : SOCK_DGRAM;
    address(&remote, 0, kind == SOCK_STREAM ? 24001 : 24002);
    memset(slots, -1, sizeof(slots));
    signal(SIGPIPE, SIG_IGN);
    setbuf(stdout, NULL);
    setbuf(stdin, NULL);
    channel = argc == 5 ? atoi(argv[4]) : -1;
    if (argc == 6) {
        slots[0] = atoi(argv[4]);
        if (fcntl(atoi(argv[5]), F_GETFD) != -1 || errno != EBADF) return 21;
        printf("%d exec 0 %d %d 0 0 0\n", getpid(), slots[0], slots[0]);
    } else {
        printf("%s %s %d\n", PROGRAM, argv[1], getpid());
    }
    int i;
    char op[32], arg[192];
    while (scanf("%31s %d %180s", op, &i, arg) == 3) {
        if (i < 0 || i >= 16) return 14;
        int before = slots[i];
        if (!strcmp(op, "fork")) {
            pid_t parent = getpid(), child = fork();
            if (child < 0) return 22;
            if (child) {
                printf("%d fork 0 %d %d %d 0 0\n", parent, before, before, child);
                // The controller inspects both live holders before releasing this one.
                char ch;
                do { ch = getchar(); } while (ch == '\n');
                _exit(ch == '+' ? 0 : 23);
            }
            while (getppid() == parent) usleep(1000);
            printf("%d orphan 0 %d %d 0 0 0\n", getpid(), before, before);
            continue;
        }
        if (!strcmp(op, "exec")) {
            int copy = fcntl(before, F_DUPFD_CLOEXEC, 4);
            if (copy < 0) return 24;
            char keep[16], drop[16];
            snprintf(keep, sizeof(keep), "%d", before);
            snprintf(drop, sizeof(drop), "%d", copy);
            execl(arg, arg, argv[1], argv[2], argv[3], keep, drop, (char *)NULL);
            return 25;
        }
        int rc = command(op, &slots[i], arg);
        int err = rc == -1 ? errno : 0;
        uint64_t cookie = 0;
        socklen_t len = sizeof(cookie);
        if (rc >= 0 && !strcmp(op, "open") &&
            (getsockopt(rc, SOL_SOCKET, SO_COOKIE, &cookie, &len) || len != sizeof(cookie)))
            return 15;
        printf("%d %s %d %d %d %d %d %llu\n", getpid(), op, i, before, slots[i],
               rc, err, (unsigned long long)cookie);
    }
    return ferror(stdin) ? 16 : 0;
}
