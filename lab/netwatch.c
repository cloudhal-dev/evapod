/* A library preloaded into one process on macOS, without root and without touching any system
 * setting. It stands between the process and the network calls of the C library:
 *
 *   NETWATCH_LOG=<file>     append every destination the process sends to or connects to, once
 *   NETWATCH_BLOCK=<file>   while this file exists, drop every UDP packet in both directions and
 *                           report success, like a firewall that drops silently
 *   NETWATCH_CUT=<file>     while this file exists, do the same, let no TCP byte through to or from
 *                           the port NETWATCH_CUT_PORT and refuse new connections to it, like a
 *                           pulled cable
 *
 * After a cut, a TCP connection that was in the middle of something may stay stuck, because the
 * process waits for an event the kernel already gave. A real network would retransmit. So a cut is
 * an honest test for UDP and a pessimistic one for TCP.
 *
 * It sees only calls made through the C library. Rust programs on macOS make all of theirs that way.
 */
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

struct msghdr_x {
    struct msghdr msg;
    size_t msg_datalen;
};
extern ssize_t sendmsg_x(int, const struct msghdr_x *, u_int, int);
extern ssize_t recvmsg_x(int, struct msghdr_x *, u_int, int);

#define INTERPOSE(mine, theirs)                                                                    \
    __attribute__((used)) static struct {                                                          \
        const void *a, *b;                                                                         \
    } interpose_##theirs __attribute__((section("__DATA,__interpose"))) = {(const void *)mine,     \
                                                                          (const void *)theirs}

static int exists(const char *variable) {
    const char *path = getenv(variable);
    return path && access(path, F_OK) == 0;
}

static int is_type(int fd, int wanted) {
    int type = 0;
    socklen_t len = sizeof type;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == wanted;
}

static int is_inet(int fd) {
    struct sockaddr_storage own;
    socklen_t len = sizeof own;
    return getsockname(fd, (struct sockaddr *)&own, &len) == 0 &&
           (own.ss_family == AF_INET || own.ss_family == AF_INET6);
}

static int udp_dropped(int fd) {
    return (exists("NETWATCH_BLOCK") || exists("NETWATCH_CUT")) && is_type(fd, SOCK_DGRAM) &&
           is_inet(fd);
}

static int is_cut_port(const struct sockaddr *address) {
    const char *port = getenv("NETWATCH_CUT_PORT");
    if (!port || !address) return 0;
    if (address->sa_family == AF_INET)
        return ntohs(((const struct sockaddr_in *)address)->sin_port) == atoi(port);
    if (address->sa_family == AF_INET6)
        return ntohs(((const struct sockaddr_in6 *)address)->sin6_port) == atoi(port);
    return 0;
}

static int tcp_stopped(int fd) {
    struct sockaddr_storage peer;
    socklen_t len = sizeof peer;
    return exists("NETWATCH_CUT") && is_type(fd, SOCK_STREAM) &&
           getpeername(fd, (struct sockaddr *)&peer, &len) == 0 &&
           is_cut_port((struct sockaddr *)&peer);
}

static void note(const char *kind, const char *what) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static char seen[512][160];
    static int count;
    const char *path = getenv("NETWATCH_LOG");
    if (!path) return;
    char line[160];
    snprintf(line, sizeof line, "%s %s\n", kind, what);
    pthread_mutex_lock(&lock);
    int known = 0;
    for (int i = 0; i < count && !known; i++) known = strcmp(seen[i], line) == 0;
    if (!known && count < 512) {
        strcpy(seen[count++], line);
        int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            (void)write(fd, line, strlen(line));
            close(fd);
        }
    }
    pthread_mutex_unlock(&lock);
}

static void note_address(const char *kind, const struct sockaddr *address) {
    char host[INET6_ADDRSTRLEN] = "?", text[130];
    if (!address) return;
    if (address->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)address;
        inet_ntop(AF_INET, &in->sin_addr, host, sizeof host);
        snprintf(text, sizeof text, "%s:%d", host, ntohs(in->sin_port));
    } else if (address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in = (const struct sockaddr_in6 *)address;
        inet_ntop(AF_INET6, &in->sin6_addr, host, sizeof host);
        snprintf(text, sizeof text, "[%s]:%d", host, ntohs(in->sin6_port));
    } else if (address->sa_family == AF_UNIX) {
        snprintf(text, sizeof text, "%.100s", ((const struct sockaddr_un *)address)->sun_path);
    } else {
        snprintf(text, sizeof text, "family %d", address->sa_family);
    }
    note(kind, text);
}

static int my_connect(int fd, const struct sockaddr *address, socklen_t len) {
    note_address(is_type(fd, SOCK_DGRAM) ? "connect-udp" : "connect-tcp", address);
    if (exists("NETWATCH_CUT") && is_type(fd, SOCK_STREAM) && is_cut_port(address))
        return errno = ENETUNREACH, -1;
    return connect(fd, address, len);
}
INTERPOSE(my_connect, connect);

static ssize_t my_sendto(int fd, const void *data, size_t size, int flags,
                         const struct sockaddr *to, socklen_t len) {
    note_address("send-udp", to);
    if (udp_dropped(fd)) return (ssize_t)size;
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    return sendto(fd, data, size, flags, to, len);
}
INTERPOSE(my_sendto, sendto);

static ssize_t my_send(int fd, const void *data, size_t size, int flags) {
    if (udp_dropped(fd)) return (ssize_t)size;
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    return send(fd, data, size, flags);
}
INTERPOSE(my_send, send);

static size_t length(const struct msghdr *message) {
    size_t total = 0;
    for (int i = 0; i < message->msg_iovlen; i++) total += message->msg_iov[i].iov_len;
    return total;
}

static ssize_t my_sendmsg(int fd, const struct msghdr *message, int flags) {
    note_address("send-udp", message->msg_name);
    if (udp_dropped(fd)) return (ssize_t)length(message);
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    return sendmsg(fd, message, flags);
}
INTERPOSE(my_sendmsg, sendmsg);

static ssize_t my_sendmsg_x(int fd, const struct msghdr_x *messages, u_int count, int flags) {
    for (u_int i = 0; i < count; i++) note_address("send-udp", messages[i].msg.msg_name);
    if (udp_dropped(fd)) return count;
    return sendmsg_x(fd, messages, count, flags);
}
INTERPOSE(my_sendmsg_x, sendmsg_x);

static ssize_t my_recvmsg_x(int fd, struct msghdr_x *messages, u_int count, int flags) {
    ssize_t got = recvmsg_x(fd, messages, count, flags);
    if (got > 0 && udp_dropped(fd)) return errno = EAGAIN, -1;
    return got;
}
INTERPOSE(my_recvmsg_x, recvmsg_x);

static ssize_t my_recvmsg(int fd, struct msghdr *message, int flags) {
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    ssize_t got = recvmsg(fd, message, flags);
    if (got > 0 && udp_dropped(fd)) return errno = EAGAIN, -1;
    return got;
}
INTERPOSE(my_recvmsg, recvmsg);

static ssize_t my_recvfrom(int fd, void *data, size_t size, int flags, struct sockaddr *from,
                           socklen_t *len) {
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    ssize_t got = recvfrom(fd, data, size, flags, from, len);
    if (got > 0 && udp_dropped(fd)) return errno = EAGAIN, -1;
    return got;
}
INTERPOSE(my_recvfrom, recvfrom);

static ssize_t my_recv(int fd, void *data, size_t size, int flags) {
    return my_recvfrom(fd, data, size, flags, NULL, NULL);
}
INTERPOSE(my_recv, recv);

static ssize_t my_read(int fd, void *data, size_t size) {
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    return read(fd, data, size);
}
INTERPOSE(my_read, read);

static ssize_t my_readv(int fd, const struct iovec *parts, int count) {
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    return readv(fd, parts, count);
}
INTERPOSE(my_readv, readv);

static ssize_t my_writev(int fd, const struct iovec *parts, int count) {
    if (tcp_stopped(fd)) return errno = EAGAIN, -1;
    return writev(fd, parts, count);
}
INTERPOSE(my_writev, writev);

static int my_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                          struct addrinfo **found) {
    note("lookup", host ? host : "(none)");
    return getaddrinfo(host, service, hints, found);
}
INTERPOSE(my_getaddrinfo, getaddrinfo);
