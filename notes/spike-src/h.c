// spike handler: report what binfmt_misc passed, optionally exec the target.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
int main(int argc, char **argv) {
    const char *mode = getenv("SPIKE_MODE");
    int depth = getenv("SPIKE_DEPTH") ? atoi(getenv("SPIKE_DEPTH")) : 0;
    char exe[4096] = {0};
    readlink("/proc/self/exe", exe, sizeof exe - 1);
    unsigned long efd = getauxval(AT_EXECFD);
    unsigned long fl = getauxval(AT_FLAGS);
    if (!mode || strcmp(mode, "quiet")) {
        fprintf(stderr, "HANDLER depth=%d execfd=%lu at_flags=%#lx exe=%s argc=%d", depth, efd, fl, exe, argc);
        for (int i = 0; i < argc; i++) fprintf(stderr, " [%s]", argv[i]);
        fprintf(stderr, "\n");
    }
    if (depth > 3) { fprintf(stderr, "HANDLER LOOP\n"); return 99; }
    char d[16]; snprintf(d, sizeof d, "%d", depth + 1); setenv("SPIKE_DEPTH", d, 1);
    if (mode && !strcmp(mode, "report")) return 0;
    if (mode && !strcmp(mode, "fexec")) {          // T/O: exec the fd we were handed
        syscall(SYS_execveat, (int)efd, "", argv, environ, 0x1000 /*AT_EMPTY_PATH*/);
        perror("execveat"); return 98;
    }
    // default (no P, no T): argv = [handler, fullpath, args...]
    execv(argv[1], argv + 1);
    perror("execv"); return 97;
}
