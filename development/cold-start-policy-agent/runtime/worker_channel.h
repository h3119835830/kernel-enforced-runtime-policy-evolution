#ifndef COLDSTART_WORKER_CHANNEL_H
#define COLDSTART_WORKER_CHANNEL_H

#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static inline int worker_channel_open(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "runtime/control.sock"};
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0) return fd;
    close(fd);
    return -1;
}

static inline int worker_channel_send(int fd, const char *data, size_t size) {
    while (size) {
        ssize_t count = send(fd, data, size, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return -1;
        data += count;
        size -= (size_t)count;
    }
    return 0;
}

static inline int worker_channel_receive(int fd) {
    unsigned char message;
    ssize_t count;
    do {
        count = recv(fd, &message, 1, 0);
    } while (count < 0 && errno == EINTR);
    return count == 1 ? message : -1;
}

#endif
