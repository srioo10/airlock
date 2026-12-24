// airlock vmm: boots Linux on /dev/kvm, then forks the running machine.
//
//   vmm -k vmlinuz -i initrd -s socket [-m MB] [-t seconds] [-w idle seconds]
//
// The guest asks to be frozen by writing to FREEZE_PORT. From then on the process is a template:
// it listens on a unix socket, and every connection gets its own copy of the machine. Guest RAM is
// private anonymous memory, so fork() is the whole copy-on-write story, and a copy can freeze again
// and become a template for more copies.
//
// Wire format: the first line a client sends is "freeze-socket<TAB>shared-file". The first is where to
// listen if that copy freezes, the second an existing file that gets the screen; either may be empty.
// Every byte after it goes to the guest's second serial port and back. Closing the socket kills the copy.
#define _GNU_SOURCE
#include <asm/bootparam.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/kvm.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define FREEZE_PORT 0x510
#define SCREEN_PORT 0x514           // guest writes the frame number of a page listing the screen's frames
#define SCREEN_PAGES 1023
#define ZERO_PAGE 0x7000
#define CMDLINE 0x20000
#define GDT 0x500
#define PML4 0x9000
#define KERNEL 0x1000000
#define MSR_TSC_DEADLINE 0x6e0
#define MAX_MSRS 512

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "vmm: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, errno ? ": %s\n" : "\n", strerror(errno));
    exit(1);
}
#define CHECK(x) ({ long r_ = (long)(x); if (r_ < 0) die("%s", #x); r_; })

// 16550 serial port, just enough for the Linux 8250 driver.
struct uart {
    int irq, in, out;              // in/out are host fds, -1 when unplugged
    uint8_t ier, lcr, mcr, scr, dll, dlm;
    int thre;                      // "transmitter empty" interrupt not yet acknowledged
    uint8_t rx[4096];
    unsigned head, tail;
};

static struct machine {
    int vm, vcpu;
    struct kvm_run *run;
    uint8_t *ram;
    size_t ram_size;
    struct uart com[2];            // com[0] console, com[1] the wire to the client
} m;

static struct {
    struct kvm_regs regs;
    struct kvm_sregs sregs;
    struct kvm_xcrs xcrs;
    struct kvm_debugregs dregs;
    struct kvm_lapic_state lapic;
    struct kvm_mp_state mp;
    struct kvm_vcpu_events events;
    struct kvm_irqchip chip[3];
    struct kvm_pit_state2 pit;
    struct kvm_clock_data clock;
    struct kvm_xsave *xsave;
    uint32_t nmsrs;
    struct kvm_msr_entry msrs[MAX_MSRS];
} saved;

// Start of the shared file. The host reads pixels after it and, through /proc/pid/mem, guest RAM.
struct shared {
    uint64_t ram_addr, ram_size;
    uint32_t pid, frames, pages;
    uint32_t pad[1017];
    uint8_t pixels[SCREEN_PAGES][4096];
};
_Static_assert(offsetof(struct shared, pixels) == 4096, "header is one page");

static struct shared *shared;
static uint32_t screen_page;          // 0: the guest has no screen
static volatile sig_atomic_t screen_due;
static int timeout_s = 60, idle_s = -1;
static size_t run_size, xsave_size;
static struct kvm_cpuid2 *cpuid;
static struct kvm_msr_list *msr_list;

static void on_signal(int sig) {
    if (sig == SIGALRM) _exit(124);
    if (sig == SIGUSR1) screen_due = 1;
    if (m.run) m.run->immediate_exit = 1;   // closes the race between checking input and KVM_RUN
}

static void irq_line(int irq, int level) {
    struct kvm_irq_level l = {.irq = irq, .level = level};
    CHECK(ioctl(m.vm, KVM_IRQ_LINE, &l));
}

static int uart_pending(struct uart *u) {
    if ((u->ier & 1) && u->head != u->tail) return 4;   // received data
    if ((u->ier & 2) && u->thre) return 2;              // transmitter empty
    return 0;
}

static void uart_irq(struct uart *u) {
    irq_line(u->irq, 0);                                // the PIC is edge triggered
    if (uart_pending(u)) irq_line(u->irq, 1);
}

static void uart_fill(struct uart *u) {
    if (u->in < 0) return;
    int got = 0;
    while (u->head - u->tail < sizeof u->rx) {
        unsigned at = u->head % sizeof u->rx;
        unsigned room = sizeof u->rx - (u->head - u->tail);
        unsigned chunk = sizeof u->rx - at < room ? sizeof u->rx - at : room;
        ssize_t n = read(u->in, u->rx + at, chunk);
        if (n == 0) _exit(0);                           // client went away: burn this copy
        if (n < 0) {
            if (errno == EAGAIN || errno == EINTR) break;
            _exit(0);
        }
        u->head += n;
        got = 1;
    }
    if (got) uart_irq(u);
}

static void write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            struct pollfd pf = {fd, POLLOUT, 0};
            if (errno == EAGAIN) { poll(&pf, 1, -1); continue; }
            if (errno == EINTR) continue;
            _exit(0);
        }
        p += w;
        n -= w;
    }
}

static void uart_out(struct uart *u, int reg, uint8_t v) {
    int dlab = u->lcr & 0x80;
    switch (reg) {
    case 0:
        if (dlab) { u->dll = v; return; }
        if (u->out >= 0) write_all(u->out, &v, 1);
        u->thre = 1;
        break;
    case 1:
        if (dlab) { u->dlm = v; return; }
        if ((v & 2) && !(u->ier & 2)) u->thre = 1;
        u->ier = v & 0xf;
        break;
    case 2: if (v & 2) u->tail = u->head; break;
    case 3: u->lcr = v; return;
    case 4: u->mcr = v; return;
    case 7: u->scr = v; return;
    default: return;
    }
    uart_irq(u);
}

static uint8_t uart_in(struct uart *u, int reg) {
    int dlab = u->lcr & 0x80;
    uint8_t v = 0;
    switch (reg) {
    case 0:
        if (dlab) return u->dll;
        if (u->head != u->tail) v = u->rx[u->tail++ % sizeof u->rx];
        if (u->head == u->tail) uart_fill(u);
        uart_irq(u);
        return v;
    case 1: return dlab ? u->dlm : u->ier;
    case 2:
        v = uart_pending(u);
        if (v == 2) u->thre = 0;
        return 0xc0 | (v ? v : 1);
    case 3: return u->lcr;
    case 4: return u->mcr;
    case 5: return 0x60 | (u->head != u->tail);
    case 6: return 0xb0;                                // carrier, DSR and CTS are always up
    default: return u->scr;
    }
}

static struct uart *uart_at(uint16_t port, int *reg) {
    *reg = port & 7;
    if ((port & ~7) == 0x3f8) return &m.com[0];
    if ((port & ~7) == 0x2f8) return &m.com[1];
    return NULL;
}

static void create_vm(void) {
    int kvm = CHECK(open("/dev/kvm", O_RDWR | O_CLOEXEC));
    if (CHECK(ioctl(kvm, KVM_GET_API_VERSION, 0)) != KVM_API_VERSION) die("unexpected KVM API version");
    m.vm = CHECK(ioctl(kvm, KVM_CREATE_VM, 0));
    CHECK(ioctl(m.vm, KVM_SET_TSS_ADDR, 0xfffbd000));
    CHECK(ioctl(m.vm, KVM_CREATE_IRQCHIP, 0));
    struct kvm_pit_config pit = {.flags = KVM_PIT_SPEAKER_DUMMY};
    CHECK(ioctl(m.vm, KVM_CREATE_PIT2, &pit));
    struct kvm_userspace_memory_region mem = {
        .memory_size = m.ram_size, .userspace_addr = (uint64_t)m.ram};
    CHECK(ioctl(m.vm, KVM_SET_USER_MEMORY_REGION, &mem));
    m.vcpu = CHECK(ioctl(m.vm, KVM_CREATE_VCPU, 0));
    if (!cpuid) {
        int n = 256;
        cpuid = calloc(1, sizeof *cpuid + n * sizeof cpuid->entries[0]);
        cpuid->nent = n;
        CHECK(ioctl(kvm, KVM_GET_SUPPORTED_CPUID, cpuid));
        for (uint32_t i = 0; i < cpuid->nent; i++) {
            struct kvm_cpuid_entry2 *e = &cpuid->entries[i];
            if (e->function == 1) e->ebx = (e->ebx & 0xffff) | (1 << 16);   // one CPU, APIC id 0
            if (e->function == 0xb || e->function == 0x1f) e->edx = 0;
        }
        msr_list = calloc(1, sizeof *msr_list + MAX_MSRS * sizeof msr_list->indices[0]);
        msr_list->nmsrs = MAX_MSRS;
        CHECK(ioctl(kvm, KVM_GET_MSR_INDEX_LIST, msr_list));
        int xs = ioctl(m.vm, KVM_CHECK_EXTENSION, KVM_CAP_XSAVE2);
        xsave_size = xs > (int)sizeof(struct kvm_xsave) ? (size_t)xs : sizeof(struct kvm_xsave);
        saved.xsave = calloc(1, xsave_size);
        run_size = CHECK(ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0));
    }
    CHECK(ioctl(m.vcpu, KVM_SET_CPUID2, cpuid));
    m.run = mmap(NULL, run_size, PROT_READ | PROT_WRITE, MAP_SHARED, m.vcpu, 0);
    if (m.run == MAP_FAILED) die("mmap kvm_run");
    close(kvm);
}

static size_t load_file(const char *path, uint8_t **out) {
    struct stat st;
    int fd = CHECK(open(path, O_RDONLY | O_CLOEXEC));
    CHECK(fstat(fd, &st));
    *out = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (*out == MAP_FAILED) die("mmap %s", path);
    close(fd);
    return st.st_size;
}

// Linux 64-bit boot protocol, Documentation/arch/x86/boot.rst.
static void load_linux(const char *kernel, const char *initrd, const char *cmdline) {
    uint8_t *k, *rd;
    size_t ksize = load_file(kernel, &k), rsize = load_file(initrd, &rd);
    if (ksize < 0x400) die("kernel image is too small");
    struct boot_params *bp = (void *)(m.ram + ZERO_PAGE);
    memcpy(&bp->hdr, k + 0x1f1, sizeof bp->hdr);
    if (bp->hdr.header != 0x53726448 || !(bp->hdr.xloadflags & XLF_KERNEL_64)) die("not a 64-bit bzImage");
    size_t setup = ((bp->hdr.setup_sects ? bp->hdr.setup_sects : 4) + 1) * 512;
    size_t rd_at = (m.ram_size - rsize) & ~0xfffUL;
    if (rsize > m.ram_size - KERNEL || setup > ksize || ksize - setup > rd_at - KERNEL || bp->hdr.init_size > rd_at - KERNEL) die("guest RAM is too small");
    memcpy(m.ram + KERNEL, k + setup, ksize - setup);
    memcpy(m.ram + rd_at, rd, rsize);
    strcpy((char *)m.ram + CMDLINE, cmdline);
    bp->hdr.type_of_loader = 0xff;
    bp->hdr.ramdisk_image = rd_at;
    bp->hdr.ramdisk_size = rsize;
    bp->hdr.cmd_line_ptr = CMDLINE;
    bp->e820_table[0] = (struct boot_e820_entry){0, 0x9fc00, 1};
    bp->e820_table[1] = (struct boot_e820_entry){0x100000, m.ram_size - 0x100000, 1};
    bp->e820_entries = 2;
    munmap(k, ksize);
    munmap(rd, rsize);

    uint64_t *gdt = (void *)(m.ram + GDT), *pt = (void *)(m.ram + PML4);
    gdt[2] = 0x00af9b000000ffff;                        // 0x10: 64-bit code
    gdt[3] = 0x00cf93000000ffff;                        // 0x18: data
    pt[0] = (PML4 + 0x1000) | 3;                        // identity map of the first 4 GB, 2 MB pages
    for (int i = 0; i < 4; i++) pt[512 + i] = (PML4 + 0x2000 + i * 0x1000) | 3;
    for (uint64_t i = 0; i < 2048; i++) pt[1024 + i] = (i << 21) | 0x83;

    struct kvm_sregs s;
    CHECK(ioctl(m.vcpu, KVM_GET_SREGS, &s));
    s.gdt.base = GDT;
    s.gdt.limit = 31;
    s.cs = (struct kvm_segment){.limit = ~0u, .selector = 0x10, .type = 11, .present = 1, .s = 1, .l = 1, .g = 1};
    s.ds = (struct kvm_segment){.limit = ~0u, .selector = 0x18, .type = 3, .present = 1, .s = 1, .db = 1, .g = 1};
    s.es = s.ss = s.fs = s.gs = s.ds;
    s.cr3 = PML4;
    s.cr4 |= 0x20;                                      // PAE
    s.efer |= 0x500;                                    // LME, LMA
    s.cr0 |= 0x80000001;                                // PG, PE
    CHECK(ioctl(m.vcpu, KVM_SET_SREGS, &s));
    struct kvm_regs r = {.rip = KERNEL + 0x200, .rsi = ZERO_PAGE, .rflags = 2, .rsp = 0x8000};
    CHECK(ioctl(m.vcpu, KVM_SET_REGS, &r));
}

static int one_msr(unsigned long req, struct kvm_msr_entry *e) {
    struct { struct kvm_msrs h; struct kvm_msr_entry e; } b = {.h.nmsrs = 1, .e = *e};
    int n = ioctl(m.vcpu, req, &b);
    *e = b.e;
    return n == 1;
}

static void save_state(void) {
    m.run->immediate_exit = 1;                          // finish the port write that brought us here
    if (ioctl(m.vcpu, KVM_RUN, 0) == 0 || errno != EINTR) die("could not settle the vcpu");
    errno = 0;
    CHECK(ioctl(m.vcpu, KVM_GET_MP_STATE, &saved.mp));
    CHECK(ioctl(m.vcpu, KVM_GET_REGS, &saved.regs));
    CHECK(ioctl(m.vcpu, KVM_GET_SREGS, &saved.sregs));
    CHECK(ioctl(m.vcpu, KVM_GET_XCRS, &saved.xcrs));
    CHECK(ioctl(m.vcpu, KVM_GET_DEBUGREGS, &saved.dregs));
    CHECK(ioctl(m.vcpu, xsave_size > sizeof(struct kvm_xsave) ? KVM_GET_XSAVE2 : KVM_GET_XSAVE, saved.xsave));
    CHECK(ioctl(m.vcpu, KVM_GET_LAPIC, &saved.lapic));
    CHECK(ioctl(m.vcpu, KVM_GET_VCPU_EVENTS, &saved.events));
    saved.nmsrs = 0;
    for (uint32_t i = 0; i < msr_list->nmsrs; i++) {
        struct kvm_msr_entry e = {.index = msr_list->indices[i]};
        if (one_msr(KVM_GET_MSRS, &e)) saved.msrs[saved.nmsrs++] = e;
    }
    for (int i = 0; i < 3; i++) {
        saved.chip[i].chip_id = i;
        CHECK(ioctl(m.vm, KVM_GET_IRQCHIP, &saved.chip[i]));
    }
    CHECK(ioctl(m.vm, KVM_GET_PIT2, &saved.pit));
    CHECK(ioctl(m.vm, KVM_GET_CLOCK, &saved.clock));
    saved.clock.flags = 0;
}

static void restore_state(void) {
    create_vm();
    for (int i = 0; i < 3; i++) CHECK(ioctl(m.vm, KVM_SET_IRQCHIP, &saved.chip[i]));
    CHECK(ioctl(m.vm, KVM_SET_PIT2, &saved.pit));
    CHECK(ioctl(m.vm, KVM_SET_CLOCK, &saved.clock));
    CHECK(ioctl(m.vcpu, KVM_SET_SREGS, &saved.sregs));
    CHECK(ioctl(m.vcpu, KVM_SET_REGS, &saved.regs));
    CHECK(ioctl(m.vcpu, KVM_SET_XCRS, &saved.xcrs));
    CHECK(ioctl(m.vcpu, KVM_SET_XSAVE, saved.xsave));
    CHECK(ioctl(m.vcpu, KVM_SET_LAPIC, &saved.lapic));
    struct kvm_msr_entry deadline = {0};
    for (uint32_t i = 0; i < saved.nmsrs; i++) {
        struct kvm_msr_entry e = saved.msrs[i];
        if (e.index == MSR_TSC_DEADLINE) deadline = e;  // must come after the TSC itself
        else one_msr(KVM_SET_MSRS, &e);                 // read-only MSRs refuse, which is fine
    }
    if (deadline.index) one_msr(KVM_SET_MSRS, &deadline);
    CHECK(ioctl(m.vcpu, KVM_SET_VCPU_EVENTS, &saved.events));
    CHECK(ioctl(m.vcpu, KVM_SET_DEBUGREGS, &saved.dregs));
    CHECK(ioctl(m.vcpu, KVM_SET_MP_STATE, &saved.mp));
}

// Copy the guest's screen out. The page list is guest controlled, so every entry is checked.
static void copy_screen(void) {
    screen_due = 0;
    if (!shared || !screen_page) return;
    uint32_t limit = m.ram_size >> 12, list[1024];
    if (screen_page >= limit) return;
    memcpy(list, m.ram + ((size_t)screen_page << 12), sizeof list);   // private copy, then validate
    uint32_t n = list[0] > SCREEN_PAGES ? SCREEN_PAGES : list[0];
    for (uint32_t i = 0; i < n; i++)
        if (list[i + 1] < limit) memcpy(shared->pixels[i], m.ram + ((size_t)list[i + 1] << 12), 4096);
    shared->pages = n;
    __atomic_add_fetch(&shared->frames, 1, __ATOMIC_RELEASE);
}

static timer_t screen_timer;

static void open_shared(const char *path) {
    shared = NULL;
    if (!path[0]) return;
    int fd = CHECK(open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW));
    CHECK(ftruncate(fd, sizeof *shared));
    shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED) die("mmap %s", path);
    close(fd);
    shared->ram_addr = (uint64_t)m.ram;
    shared->ram_size = m.ram_size;
    shared->pid = getpid();
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    struct itimerspec every = {{0, 33000000}, {0, 33000000}};
    CHECK(timer_create(CLOCK_MONOTONIC, &ev, &screen_timer));
    CHECK(timer_settime(screen_timer, 0, &every, NULL));
}

// If the guest ever breaks out of KVM into this process, this is what it finds: no files except
// /dev/kvm and the run's own directory, no way to start a program, reach the network or touch another process.
static void lock_down(const char *dir) {
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    struct landlock_ruleset_attr all = {.handled_access_fs = (LANDLOCK_ACCESS_FS_REFER << 1) - 1};
    int rules = syscall(SYS_landlock_create_ruleset, &all, sizeof all.handled_access_fs, 0);
    if (rules < 0) die("landlock is required");
    const struct { const char *path; uint64_t may; } allow[] = {
        {"/dev/kvm", LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE},
        {dir, LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_SOCK |
              LANDLOCK_ACCESS_FS_REMOVE_FILE},
    };
    for (int i = 0; i < 2; i++) {
        struct landlock_path_beneath_attr a = {.allowed_access = allow[i].may, .parent_fd = CHECK(open(allow[i].path, O_PATH | O_CLOEXEC))};
        CHECK(syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &a, 0));
        close(a.parent_fd);
    }
    CHECK(syscall(SYS_landlock_restrict_self, rules, 0));
    close(rules);

    static const int denied[] = {SYS_execve, SYS_execveat, SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev,
        SYS_connect, SYS_sendto, SYS_sendmsg, SYS_tkill, SYS_mount, SYS_unshare, SYS_setns, SYS_bpf, SYS_io_uring_setup,
        SYS_userfaultfd, SYS_keyctl, SYS_add_key, SYS_perf_event_open, SYS_pidfd_open, SYS_pidfd_getfd, SYS_chmod, SYS_fchmodat};
    enum { N = sizeof denied / sizeof *denied };
    struct sock_filter f[N + 7] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, N + 1, 0),            // x32 numbers
    };
    for (int i = 0; i < N; i++) f[5 + i] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, denied[i], N - i, 0);
    f[5 + N] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[6 + N] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    struct sock_fprog prog = {N + 7, f};
    CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog));
}

static int listen_on(const char *path) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof a.sun_path) die("socket path is too long");
    strcpy(a.sun_path, path);
    int s = CHECK(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    mode_t old = umask(077);
    CHECK(bind(s, (void *)&a, sizeof a));
    umask(old);
    CHECK(listen(s, 128));
    return s;
}

// Turns this process into a template. Returns only in a child, which is a fresh copy of the machine.
static void freeze(char *path, size_t path_size) {
    if (!path[0]) _exit(0);                             // nobody asked for copies of this one
    save_state();
    void *run = m.run;
    m.run = NULL;                                       // a signal may arrive at any time and looks at this
    munmap(run, run_size);
    if (shared) timer_delete(screen_timer);
    close(m.vcpu);
    close(m.vm);
    alarm(0);
    if (m.com[1].in >= 0) fcntl(m.com[1].in, F_SETFL, O_NONBLOCK);   // no SIGIO for a template
    int s = listen_on(path);
    struct pollfd pf[2] = {{s, POLLIN, 0}, {m.com[1].in, 0, 0}};     // [1]: only reports hang-up
    for (;;) {
        int ready = poll(pf, 2, m.com[1].in < 0 && idle_s > 0 ? idle_s * 1000 : -1);
        if (ready < 0) { if (errno == EINTR) continue; die("poll"); }
        if (ready == 0) { unlink(path); _exit(0); }     // a warm machine nobody used for a while
        if (pf[1].revents) { unlink(path); _exit(0); }  // the client that made the template left
        int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) continue;
        pid_t pid = fork();
        if (pid != 0) {
            if (pid < 0) perror("vmm: fork");
            close(c);
            continue;
        }
        close(s);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);      // Ubuntu lets only a parent look at our memory, and that may be a command that is long gone
        if (m.com[1].in >= 0) close(m.com[1].in);
        alarm(timeout_s);
        char line[2 * sizeof(struct sockaddr_un)];
        size_t n = 0;
        for (char ch; read(c, &ch, 1) == 1 && ch != '\n';) {
            if (n + 1 >= sizeof line) _exit(1);
            line[n++] = ch;
        }
        line[n] = 0;
        char *tab = strchr(line, '\t');
        if (tab) *tab++ = 0;
        if (strlen(line) >= path_size) _exit(1);
        strcpy(path, line);
        restore_state();
        open_shared(tab ? tab : "");
        m.com[1].in = m.com[1].out = c;
        m.com[1].head = m.com[1].tail = 0;
        CHECK(fcntl(c, F_SETOWN, getpid()));
        CHECK(fcntl(c, F_SETFL, O_NONBLOCK | O_ASYNC));
        return;
    }
}

int main(int argc, char **argv) {
    const char *kernel = NULL, *initrd = NULL;
    char path[108] = "";
    size_t mb = 512;
    for (int o; (o = getopt(argc, argv, "k:i:s:m:t:w:")) != -1;) switch (o) {
        case 'k': kernel = optarg; break;
        case 'i': initrd = optarg; break;
        case 's': snprintf(path, sizeof path, "%s", optarg); break;
        case 'm': mb = strtoul(optarg, NULL, 10); break;
        case 't': timeout_s = atoi(optarg); break;
        case 'w': idle_s = atoi(optarg); break;
        default: return 2;
    }
    if (!kernel || !initrd || !path[0] || mb < 128 || mb > 3072) {
        fprintf(stderr, "usage: vmm -k vmlinuz -i initrd -s socket [-m 128..3072] [-t seconds] [-w idle seconds]\n");
        return 2;
    }
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGIO, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGUSR1, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    if (idle_s < 0) prctl(PR_SET_PDEATHSIG, SIGKILL);   // a warm machine (-w) outlives the command that started it

    m.ram_size = mb << 20;
    m.ram = mmap(NULL, m.ram_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (m.ram == MAP_FAILED) die("mmap guest RAM");
    m.com[0] = (struct uart){.irq = 4, .in = -1, .out = 2};
    m.com[1] = (struct uart){.irq = 3, .in = -1, .out = -1};
    create_vm();
    char cmdline[256];      // files live in memory. Left alone, a kernel gives them half of what it thinks it has, and Ubuntu's thinks it has very little
    snprintf(cmdline, sizeof cmdline, "console=ttyS0 quiet acpi=off pci=off nokaslr reboot=k panic=-1 initramfs_options=size=%zum", (m.ram_size >> 20) * 5 / 8);
    load_linux(kernel, initrd, cmdline);
    char dir[sizeof path];
    strcpy(dir, path);
    char *slash = strrchr(dir, '/');
    if (!slash) die("the socket needs a full path");
    *slash = 0;
    lock_down(dir);
    alarm(120);                                         // for booting. -t is for a copy that runs

    for (;;) {
        uart_fill(&m.com[1]);
        if (screen_due) copy_screen();
        if (ioctl(m.vcpu, KVM_RUN, 0) < 0) {
            if (errno != EINTR && errno != EAGAIN) die("KVM_RUN");
            errno = 0;
            m.run->immediate_exit = 0;
            continue;
        }
        switch (m.run->exit_reason) {
        case KVM_EXIT_IO: {
            uint8_t *d = (uint8_t *)m.run + m.run->io.data_offset;
            int out = m.run->io.direction == KVM_EXIT_IO_OUT, reg;
            uint16_t port = m.run->io.port;
            struct uart *u = uart_at(port, &reg);
            if (out && port == FREEZE_PORT) { freeze(path, sizeof path); break; }
            if (out && port == SCREEN_PORT && m.run->io.size == 4) { memcpy(&screen_page, d, 4); break; }
            if (out && port == 0x64 && *d == 0xfe) _exit(0);             // guest pressed reset
            for (uint32_t i = 0; i < m.run->io.count; i++, d += m.run->io.size) {
                if (!out) memset(d, port == 0x64 ? 0 : 0xff, m.run->io.size);
                if (!u || m.run->io.size != 1) continue;
                if (out) uart_out(u, reg, *d);
                else *d = uart_in(u, reg);
            }
            break;
        }
        case KVM_EXIT_MMIO:
            if (!m.run->mmio.is_write) memset(m.run->mmio.data, 0xff, sizeof m.run->mmio.data);
            break;
        case KVM_EXIT_HLT:
        case KVM_EXIT_SHUTDOWN:
            _exit(0);
        default:
            die("unexpected exit %u", m.run->exit_reason);
        }
    }
}
