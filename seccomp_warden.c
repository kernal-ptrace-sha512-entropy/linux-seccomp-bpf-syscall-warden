#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

static void seccomp_sigsys_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)sig;
    if (info->si_code != SYS_SECCOMP) return;

    ucontext_t *uc = (ucontext_t *)ucontext;
    greg_t sys_nr = uc->uc_mcontext.gregs[REG_RAX];
    greg_t arg0   = uc->uc_mcontext.gregs[REG_RDI];
    greg_t arg1   = uc->uc_mcontext.gregs[REG_RSI];
    greg_t arg2   = uc->uc_mcontext.gregs[REG_RDX];
    greg_t rip    = uc->uc_mcontext.gregs[REG_RIP];
    greg_t rsp    = uc->uc_mcontext.gregs[REG_RSP];

    fprintf(stderr, "\n====================================================================\n");
    fprintf(stderr, "[KERNEL BPF TRAP // SYSCALL INTERCEPTED] Unauthorized Execution!\n");
    fprintf(stderr, "====================================================================\n");
    fprintf(stderr, "  -> Blocked Syscall NR      : %lld (x86_64)\n", (long long)sys_nr);
    fprintf(stderr, "  -> Trapped RIP             : 0x%016llx\n", (unsigned long long)rip);
    fprintf(stderr, "  -> Trapped RSP             : 0x%016llx\n", (unsigned long long)rsp);
    fprintf(stderr, "  -> Registers [RDI/RSI/RDX] : 0x%llx | 0x%llx | 0x%llx\n",
            (unsigned long long)arg0, (unsigned long long)arg1, (unsigned long long)arg2);
    if (sys_nr == __NR_execve && arg0 != 0) {
        fprintf(stderr, "  -> Payload Target          : \"%s\"\n", (const char *)(uintptr_t)arg0);
    }
    fprintf(stderr, "  -> Kernel Verdict          : SECCOMP_RET_TRAP -> Process Terminated\n");
    fprintf(stderr, "====================================================================\n");
    fflush(stderr);
    _exit(159);
}

static void install_kernel_bpf_warden(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = seccomp_sigsys_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL) != 0) {
        perror("sigaction SIGSYS");
        exit(EXIT_FAILURE);
    }

    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve,       4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat,     3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace,       2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_memfd_create, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_init_module,  0, 1),

        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl NO_NEW_PRIVS");
        exit(EXIT_FAILURE);
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        perror("prctl SECCOMP_MODE_FILTER");
        exit(EXIT_FAILURE);
    }

    printf("[+] Kernel BPF Syscall Filter Loaded (%u raw BPF instructions)\n", prog.len);
    printf("    Target Arch : AUDIT_ARCH_X86_64 (0x%x)\n", AUDIT_ARCH_X86_64);
    printf("    Trapped NRs : execve(%d), execveat(%d), ptrace(%d), memfd_create(%d), init_module(%d)\n\n",
           __NR_execve, __NR_execveat, __NR_ptrace, __NR_memfd_create, __NR_init_module);
}

int main(void) {
    printf("=== Linux Kernel Seccomp-BPF Syscall Warden & Forensic Trap ===\n\n");
    install_kernel_bpf_warden();

    printf("[*] Phase 1: Executing whitelisted kernel syscalls (PID: %d)...\n", getpid());
    printf("[+] Phase 1 Passed: Allowed by Kernel BPF VM.\n\n");

    printf("[*] Phase 2: Simulating shellcode payload invoking execve(\"/bin/sh\")...\n");
    char *const argv[] = {"/bin/sh", NULL};
    char *const envp[] = {NULL};
    execve("/bin/sh", argv, envp);

    return 0;
}
