// What an attacker can do from inside the VMM process after lock_down().
#define main vmm_main
#include "../vmm.c"
#undef main
#include <sys/wait.h>
#define DIES(code) ({ pid_t p_ = fork(); int st_; if (!p_) { code; _exit(0); } waitpid(p_, &st_, 0); WIFSIGNALED(st_) && WTERMSIG(st_) == SIGSYS; })
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    char inside[200];
    snprintf(inside, sizeof inside, "%s/ok", argv[1]);
    lock_down(argv[1]);
    char *sh[] = {"/bin/sh", "-c", "id", NULL};
    struct { const char *what; int good; } t[] = {
        {"cannot read /etc/passwd", open("/etc/passwd", O_RDONLY) < 0 && errno == EACCES},
        {"cannot list the home folder", open(getenv("HOME"), O_RDONLY | O_DIRECTORY) < 0 && errno == EACCES},
        {"cannot create files elsewhere", open("/tmp/airlock-escape", O_CREAT | O_WRONLY, 0600) < 0 && errno == EACCES},
        {"can open /dev/kvm", open("/dev/kvm", O_RDWR) >= 0},
        {"can use the run's own files", open(inside, O_RDWR) >= 0},
        {"dies on execve", DIES(execve(sh[0], sh, NULL))},
        {"dies on connect", DIES(connect(socket(AF_INET, SOCK_STREAM, 0), (void *)"", 0))},
        {"dies on ptrace", DIES(syscall(SYS_ptrace, 16, getppid(), 0, 0))},
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) { printf("%s %s\n", t[i].good ? "ok  " : "FAIL", t[i].what); bad |= !t[i].good; }
    return bad;
}
