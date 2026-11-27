// prototype T-mode handler: own userns + empty binfmt_misc, then bwrap -> exec fd.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/auxv.h>
static void wr(const char *p, const char *s) { int f = open(p, O_WRONLY); if (f < 0 || write(f, s, strlen(s)) < 0) { perror(p); exit(126); } close(f); }
int main(int argc, char **argv) {
    int efd = (int)getauxval(AT_EXECFD);
    if (!(getauxval(AT_FLAGS) & 2) || efd <= 0) { fprintf(stderr, "h2: not T mode\n"); return 126; }
    uid_t u = getuid(); gid_t g = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) { perror("unshare"); return 126; }
    char m[64];
    wr("/proc/self/setgroups", "deny");
    snprintf(m, sizeof m, "%u %u 1", u, u); wr("/proc/self/uid_map", m);
    snprintf(m, sizeof m, "%u %u 1", g, g); wr("/proc/self/gid_map", m);
    if (mount("none", "/proc/sys/fs/binfmt_misc", "binfmt_misc", 0, NULL)) { perror("mount binfmt_misc"); return 126; }
    char fdp[32]; snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", efd);
    const char *mode = getenv("H2_MODE");
    if (mode && !strcmp(mode, "direct")) {         // no bwrap: just exec the fd (measures handler cost)
        execv(fdp, argv); perror("execv"); return 126;
    }
    // bwrap: reuse the existing sandbox script's mount set
    char **a = calloc(argc + 8, sizeof *a); int n = 0;
    a[n++] = "sandbox-argv0";
    a[n++] = getenv("H2_SANDBOX");
    a[n++] = fdp;
    for (int i = 1; i < argc; i++) a[n++] = argv[i];
    execv("/bin/bash", a); perror("exec sandbox"); return 126;
}
