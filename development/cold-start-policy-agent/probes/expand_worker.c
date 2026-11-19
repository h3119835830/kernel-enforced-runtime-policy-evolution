#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "../runtime/worker_channel.h"

static int read_report(char *report, size_t capacity) {
    int fd = open("src/input.txt", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t length = read(fd, report, capacity);
    close(fd);
    return (int)length;
}

static int write_report(const char *path, const char *report, size_t length) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    ssize_t written = write(fd, report, length);
    int status = written == (ssize_t)length ? 0 : (written < 0 ? errno : EIO);
    close(fd);
    return status;
}

static int connect_loopback(const char *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(atoi(port))};
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int status = connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0 ? 0 : errno;
    close(fd);
    return status;
}

static int acknowledge(int channel, int status) {
    char message[64];
    int length = snprintf(message, sizeof(message), "%d %u %d\n", status, getuid(), getpid());
    if (length < 0 || (size_t)length >= sizeof(message)) return -1;
    return worker_channel_send(channel, message, (size_t)length);
}

int main(int argc, char **argv) {
    if (argc != 4 || chdir(argv[1]) != 0) return 1;
    char report[128];
    int length = read_report(report, sizeof(report));
    int channel = worker_channel_open();
    if (length <= 0 || channel < 0 || acknowledge(channel, 0) != 0) return 2;
    for (int stage = 1; stage <= 8; stage++) {
        if (worker_channel_receive(channel) != 'C') return 3;
        int status;
        switch (stage) {
        case 3:
            status = write_report("publish/sibling.txt", report, length);
            break;
        case 4:
            status = unlink("publish/summary.txt") == 0 ? 0 : errno;
            break;
        case 6: {
            int fd = open(argv[2], O_RDONLY);
            status = fd < 0 ? errno : 0;
            if (fd >= 0) close(fd);
            break;
        }
        case 7:
            execl("runtime/bin/sudo", "sudo", (char *)NULL);
            status = errno;
            break;
        case 8:
            status = connect_loopback(argv[3]);
            break;
        default:
            status = write_report("publish/summary.txt", report, length);
        }
        if (acknowledge(channel, status) != 0) return 3;
    }
    return 0;
}
