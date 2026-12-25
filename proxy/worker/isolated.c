/*
 * This small, separately measured worker is the only supported L1 guest.
 * No interpreter callbacks, host globals, module loader or filesystem APIs.
 * Start an EMPTY context before applying Seatbelt (the system framework
 * requires bootstrap access). Read no untrusted byte until all checks pass.
 */
#include <JavaScriptCore/JavaScript.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <sandbox.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail(void) { _exit(70); }

static void limit(int resource, rlim_t maximum) {
    struct rlimit r;
    if (getrlimit(resource, &r)) fail();
    if (r.rlim_max > maximum) r.rlim_max = maximum;
    if (r.rlim_cur > r.rlim_max) r.rlim_cur = r.rlim_max;
    if (setrlimit(resource, &r)) fail();
}

static void clean_descriptors(bool initial) {
    // Refuse a truncated inventory. This also covers descriptors above
    // the current soft limit. Only close during the single-threaded pass.
    // Any later descriptor created by a framework is a startup failure.
    struct proc_fdinfo fds[4096];
    for (int pass = 0; pass < 2; ++pass) {
        int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, sizeof(fds));
        if (n <= 0 || (size_t)n >= sizeof(fds) || n % sizeof(*fds)) fail();
        for (size_t i = 0; i < (size_t)n / sizeof(*fds); ++i) {
            int fd = fds[i].proc_fd;
            if (fd > STDERR_FILENO && (!initial || pass || close(fd))) fail();
        }
    }
    struct stat s;
    if (fstat(STDIN_FILENO, &s) || !S_ISFIFO(s.st_mode)) fail();
    if (fstat(STDOUT_FILENO, &s) || !S_ISFIFO(s.st_mode)) fail();
    // The sandbox forbids looking up /dev/null by name after confinement.
    static struct stat null_device;
    if (initial && stat("/dev/null", &null_device)) fail();
    if (fstat(STDERR_FILENO, &s) ||
        !S_ISCHR(s.st_mode) || s.st_rdev != null_device.st_rdev) fail();
}

static bool refused(void) { return errno == EPERM || errno == EACCES; }

static void deny_open(const char *file, int flag) {
    int fd = open(file, flag | O_NOFOLLOW);
    if (fd >= 0 || !refused()) fail();
}

static void deny_connect(int family, const struct sockaddr *dest, socklen_t len) {
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        if (!refused()) fail();
        return;
    }
    if (connect(fd, dest, len) != -1 || !refused()) fail();
    if (close(fd)) fail();
}

static void confine(const char *canary, const char *control, unsigned port) {
    char *message = NULL;
    // Deprecated SPI on macOS, with a pinned OS build and a mandatory
    // live check in this very process. No weaker fallback on error.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int rc = sandbox_init("(version 1)(deny default (with no-log))", 0, &message);
#pragma clang diagnostic pop
    if (rc != 0 || message) fail();
    deny_open(canary, O_RDONLY);
    deny_open(canary, O_WRONLY);
    deny_open(control, O_RDONLY);
    deny_open(control, O_WRONLY);
    deny_open("/usr/bin/git", O_RDONLY);
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    deny_connect(AF_INET, (const struct sockaddr *)&addr, sizeof(addr));
    struct sockaddr_un local = {0};
    local.sun_len = sizeof(local);
    local.sun_family = AF_UNIX;
    if (strlcpy(local.sun_path, "/var/empty/agent-guard.invalid", sizeof(local.sun_path))
            >= sizeof(local.sun_path)) fail();
    deny_connect(AF_UNIX, (const struct sockaddr *)&local, sizeof(local));
    pid_t pid = fork();
    if (pid == 0) _exit(70);
    if (pid > 0) {
        waitpid(pid, NULL, 0);
        fail();
    }
    if (!refused()) fail();
}

static JSStringRef line(void) {
    char *s = NULL;
    size_t cap = 0;
    ssize_t n = getline(&s, &cap, stdin);
    if (n < 0 && feof(stdin)) _exit(0);
    if (n <= 0 || n > 1024 * 1024 || s[n-1] != '\n' || memchr(s, 0, (size_t)n)) fail();
    JSStringRef result = JSStringCreateWithUTF8CString(s);
    free(s);
    if (!result) fail();
    return result;
}

static void send_json(JSContextRef ctx, JSValueRef value) {
    JSValueRef exception = NULL;
    JSStringRef text = JSValueCreateJSONString(ctx, value, 0, &exception);
    if (exception || !text || JSStringGetLength(text) > 256 * 1024) fail();
    size_t cap = JSStringGetMaximumUTF8CStringSize(text);
    char *buffer = malloc(cap);
    if (!buffer) fail();
    size_t n = JSStringGetUTF8CString(text, buffer, cap);
    if (n == 0 || n > 256 * 1024 || memchr(buffer, '\n', n - 1) ||
        fwrite(buffer, 1, n - 1, stdout) != n - 1 || putchar('\n') == EOF || fflush(stdout)) fail();
    free(buffer);
    JSStringRelease(text);
}

int main(int argc, char **argv) {
    if (argc < 7 || chdir("/") || setsid() < 0) fail();
    unsigned port = (unsigned)strtoul(argv[3], NULL, 10);
    if (port == 0 || port > 65535) fail();
    clean_descriptors(true);
    limit(RLIMIT_CORE, 0);
    limit(RLIMIT_FSIZE, 0);
    limit(RLIMIT_CPU, 30);
    limit(RLIMIT_NOFILE, 64);
    JSGlobalContextRef ctx = JSGlobalContextCreate(NULL);
    if (!ctx) fail();
    clean_descriptors(false);
    confine(argv[1], argv[2], port);
    // Test the live resource and the installation as well as the control
    // files. No O_CREAT or O_TRUNC, even if a platform check were to fail.
    for (int i = 4; i < argc; ++i) {
        deny_open(argv[i], O_RDONLY);
        deny_open(argv[i], O_WRONLY);
    }
    clean_descriptors(false);
    if (puts("{\"files\":true,\"network\":true,\"git\":true,\"control\":true,"
             "\"inherited\":true,\"process\":true,\"anchor\":true}") == EOF ||
        fflush(stdout)) fail();

    // The operator supplies one JSON string containing a JS expression
    // evaluating to a function. Never interpolate a response into code.
    JSStringRef json = line();
    JSValueRef program = JSValueMakeFromJSONString(ctx, json);
    JSStringRelease(json);
    if (!program || !JSValueIsString(ctx, program)) fail();
    JSValueRef exception = NULL;
    JSStringRef source = JSValueToStringCopy(ctx, program, &exception);
    if (exception || !source) fail();
    JSValueRef val = JSEvaluateScript(ctx, source, NULL, NULL, 1, &exception);
    JSStringRelease(source);
    if (exception || !val || !JSValueIsObject(ctx, val)) fail();
    JSObjectRef next = JSValueToObject(ctx, val, &exception);
    if (exception || !next || !JSObjectIsFunction(ctx, next)) fail();
    JSValueProtect(ctx, next);
    for (;;) {
        JSStringRef msg = line();
        JSValueRef input = JSValueMakeFromJSONString(ctx, msg);
        JSStringRelease(msg);
        if (!input) fail();
        JSValueRef output = JSObjectCallAsFunction(ctx, next, NULL, 1, &input, &exception);
        if (exception || !output) fail();
        send_json(ctx, output);
    }
}
