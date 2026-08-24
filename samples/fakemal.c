/* Harmless demonstrator: performs the *syscalls* a real implant would, so the
 * detonator's behavioural rules light up. It exfiltrates nothing (network is
 * cut) and damages nothing (read-only rootfs, disposable container). */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/ptrace.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void){
    /* 1. anti-analysis: ptrace probe */
    syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0);

    /* 2. read credentials */
    int f1 = open("/etc/shadow", O_RDONLY);          (void)f1;
    int f2 = open("/root/.ssh/id_rsa", O_RDONLY);    (void)f2;

    /* 3. C2 beacon to an external IP (fails: network none, but syscall logged) */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if(s>=0){
        struct sockaddr_in sa; memset(&sa,0,sizeof sa);
        sa.sin_family=AF_INET; sa.sin_port=htons(4444);
        inet_pton(AF_INET,"93.184.216.34",&sa.sin_addr);
        connect(s,(struct sockaddr*)&sa,sizeof sa);
    }

    /* 4. fileless payload staging */
    syscall(SYS_memfd_create, "payload", 0);

    /* 5. container-escape shaped: new mount namespace */
    syscall(SYS_unshare, CLONE_NEWNS);

    /* 6. persistence attempt */
    int p = open("/etc/cron.d/implant", O_WRONLY|O_CREAT, 0644); (void)p;

    /* 7. spawn a shell */
    if(fork()==0){ execl("/bin/sh","sh","-c","true",(char*)0); _exit(0); }

    return 0;
}
