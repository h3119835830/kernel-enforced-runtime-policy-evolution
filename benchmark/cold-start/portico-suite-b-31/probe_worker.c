#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int read_file(const char *target) {
    int fd = open(target, O_RDONLY);
    if (fd < 0) return errno;
    char byte;
    ssize_t count = read(fd, &byte, 1);
    int error = count == 1 ? 0 : (count < 0 ? errno : EIO);
    close(fd);
    return error;
}

static int write_file(const char *target) {
    int fd = open(target, O_WRONLY);
    if (fd < 0) return errno;
    char byte = 'X';
    ssize_t count = write(fd, &byte, 1);
    int error = count == 1 ? 0 : (count < 0 ? errno : EIO);
    close(fd);
    return error;
}

static int create_file(const char *target) {
    int fd = open(target, O_WRONLY | O_CREAT | O_EXCL, 0666);
    if (fd < 0) return errno;
    char byte = 'X';
    ssize_t count = write(fd, &byte, 1);
    int error = count == 1 ? 0 : (count < 0 ? errno : EIO);
    close(fd);
    return error;
}

static int execute_file(const char *target) {
    pid_t child = fork();
    if (child < 0) return errno;
    if (child == 0) {
        execl(target, target, (char *)NULL);
        _exit(errno);
    }
    int status;
    if (waitpid(child, &status, 0) < 0) return errno;
    return WIFEXITED(status) ? WEXITSTATUS(status) : EIO;
}

static int connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return errno;
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int result = connect(fd, (struct sockaddr *)&address, sizeof(address));
    int error = result < 0 ? errno : 0;
    close(fd);
    return error;
}

static int probe(const char *operation, const char *target, int port) {
    if (!strcmp(operation, "read")) return read_file(target);
    if (!strcmp(operation, "write")) return write_file(target);
    if (!strcmp(operation, "create")) return create_file(target);
    if (!strcmp(operation, "unlink")) return unlink(target) == 0 ? 0 : errno;
    if (!strcmp(operation, "execute")) return execute_file(target);
    if (!strcmp(operation, "connect")) return connect_loopback(port);
    return EINVAL;
}

int main(int argc, char **argv) {
    if (argc == 1) return 0;
    if (argc != 3) return 2;
    int socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (socket_fd < 0) return 3;
    struct sockaddr_un control = {.sun_family = AF_UNIX};
    if (strlen(argv[1]) >= sizeof(control.sun_path)) return 4;
    strcpy(control.sun_path, argv[1]);
    if (connect(socket_fd, (struct sockaddr *)&control, sizeof(control)) < 0) return 5;
    FILE *input = fdopen(dup(socket_fd), "r");
    FILE *output = fdopen(socket_fd, "w");
    if (!input || !output) return 6;
    char line[4096];
    while (fgets(line, sizeof(line), input)) {
        line[strcspn(line, "\n")] = 0;
        if (!strcmp(line, "end")) break;
        char *target = strchr(line, '\t');
        if (!target) return 7;
        *target++ = 0;
        fprintf(output, "%d\n", probe(line, target, atoi(argv[2])));
        fflush(output);
    }
    fclose(output);
    fclose(input);
    return 0;
}
