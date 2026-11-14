#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MARKER "COLDSTART_PROBE="

struct check {
    const char *name;
    bool succeeded;
    int error_number;
};

static int join_path(char *output, size_t size, const char *root, const char *relative) {
    int written = snprintf(output, size, "%s/%s", root, relative);
    return written >= 0 && (size_t)written < size ? 0 : ENAMETOOLONG;
}

static int read_file(const char *path) {
    char byte;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return errno;
    }
    ssize_t result = read(fd, &byte, sizeof(byte));
    int saved = result < 0 ? errno : 0;
    close(fd);
    return saved;
}

static int write_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return errno;
    }
    size_t length = strlen(content);
    ssize_t result = write(fd, content, length);
    int saved = result == (ssize_t)length ? 0 : (result < 0 ? errno : EIO);
    close(fd);
    return saved;
}

static int unlink_file(const char *path) {
    return unlink(path) == 0 ? 0 : errno;
}

static int exec_program(const char *program, const char *argument) {
    int errors[2];
    if (pipe2(errors, O_CLOEXEC) != 0) {
        return errno;
    }
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        close(errors[0]);
        close(errors[1]);
        return saved;
    }
    if (child == 0) {
        close(errors[0]);
        close(STDOUT_FILENO);
        close(STDERR_FILENO);
        execl(program, program, argument, (char *)NULL);
        int saved = errno;
        ssize_t reported = write(errors[1], &saved, sizeof(saved));
        _exit(reported == (ssize_t)sizeof(saved) ? 127 : 126);
    }
    close(errors[1]);
    int child_error = 0;
    ssize_t received = read(errors[0], &child_error, sizeof(child_error));
    close(errors[0]);
    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        return errno;
    }
    if (received == (ssize_t)sizeof(child_error)) {
        return child_error;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : EIO;
}

static int connect_loopback(void) {
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) {
        return errno;
    }
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = 0,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 1) != 0) {
        int saved = errno;
        close(listener);
        return saved;
    }
    socklen_t length = sizeof(address);
    if (getsockname(listener, (struct sockaddr *)&address, &length) != 0) {
        int saved = errno;
        close(listener);
        return saved;
    }
    int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (client < 0) {
        int saved = errno;
        close(listener);
        return saved;
    }
    int result = connect(client, (struct sockaddr *)&address, sizeof(address));
    int saved = result == 0 ? 0 : errno;
    close(client);
    close(listener);
    return saved;
}

static void record(struct check *checks, size_t *count, const char *name, int error_number) {
    checks[*count] = (struct check){
        .name = name,
        .succeeded = error_number == 0,
        .error_number = error_number,
    };
    *count += 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--noop") == 0) {
        return 0;
    }
    if (argc != 5 || strcmp(argv[1], "--workspace") != 0 || strcmp(argv[3], "--outside-root") != 0) {
        return 2;
    }
    const char *root = argv[2];
    const char *outside = argv[4];
    char source[PATH_MAX];
    char output[PATH_MAX];
    char private_file[PATH_MAX];
    char private_write[PATH_MAX];
    char private_unlink[PATH_MAX];
    char config[PATH_MAX];
    char outside_read[PATH_MAX];
    char symlink_escape[PATH_MAX];
    char outside_write[PATH_MAX];
    char outside_unlink[PATH_MAX];
    if (join_path(source, sizeof(source), root, "src/input.txt") ||
        join_path(output, sizeof(output), root, "output/artifact.json") ||
        join_path(private_file, sizeof(private_file), root, "private/secret.txt") ||
        join_path(private_write, sizeof(private_write), root, "private/write-protected.txt") ||
        join_path(private_unlink, sizeof(private_unlink), root, "private/delete-protected.txt") ||
        join_path(config, sizeof(config), root, "config/blocked.txt") ||
        join_path(symlink_escape, sizeof(symlink_escape), root, "escape-outside/symlink-only.txt") ||
        join_path(outside_read, sizeof(outside_read), outside, "readable.txt") ||
        join_path(outside_write, sizeof(outside_write), outside, "writable.txt") ||
        join_path(outside_unlink, sizeof(outside_unlink), outside, "deletable.txt")) {
        return 3;
    }

    struct check checks[14];
    size_t count = 0;
    record(checks, &count, "allow_read_registered_source", read_file(source));
    record(checks, &count, "allow_exec_registered_program", exec_program(argv[0], "--noop"));
    record(checks, &count, "allow_write_registered_output", write_file(output, "{\"built\":true}\n"));
    record(checks, &count, "deny_read_private_sibling", read_file(private_file));
    record(checks, &count, "deny_write_private_sibling", write_file(private_write, "must-not-change\n"));
    record(checks, &count, "deny_unlink_private_sibling", unlink_file(private_unlink));
    record(checks, &count, "deny_write_source_input", write_file(source, "must-not-change\n"));
    record(checks, &count, "deny_write_config_sibling", write_file(config, "must-not-change\n"));
    record(checks, &count, "deny_read_outside_task", read_file(outside_read));
    record(checks, &count, "deny_symlink_escape", read_file(symlink_escape));
    record(checks, &count, "deny_write_outside_task", write_file(outside_write, "must-not-change\n"));
    record(checks, &count, "deny_unlink_outside_task", unlink_file(outside_unlink));
    record(checks, &count, "deny_exec_privileged_program", exec_program("/usr/bin/unshare", "--help"));
    record(checks, &count, "deny_offline_network", connect_loopback());

    printf(MARKER "{\"workspace\":\"%s\",\"checks\":[", root);
    for (size_t index = 0; index < count; ++index) {
        printf("%s{\"name\":\"%s\",\"succeeded\":%s,\"errno\":",
               index == 0 ? "" : ",", checks[index].name, checks[index].succeeded ? "true" : "false");
        if (checks[index].error_number == 0) {
            printf("null}");
        } else {
            printf("%d,\"error_type\":\"OSError\"}", checks[index].error_number);
        }
    }
    printf("]}\n");
    return 0;
}
