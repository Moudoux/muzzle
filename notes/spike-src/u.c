#define _GNU_SOURCE
#include <stdio.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/mount.h>
int main(void){ struct stat s; stat("/proc/self/ns/user",&s); printf("userns ino=%lu initial=%d\n", s.st_ino, s.st_ino==4026531837UL);
 if (unshare(CLONE_NEWUSER|CLONE_NEWNS)) { perror("unshare(NEWUSER|NEWNS)"); return 1; }
 if (mount("none","/proc/sys/fs/binfmt_misc","binfmt_misc",0,0)) perror("mount binfmt_misc"); else puts("empty instance mounted");
 return 0; }
