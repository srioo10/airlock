#!/usr/bin/python3 -I
"""PID 1 inside the airlock. Boots, freezes, and after every wake does what the host asks.

It talks to the host over the second serial port, one JSON object per line. The program under test runs
as an ordinary user, with a fake home, a fake internet and kernel tracing on.
"""
import base64, ctypes, errno, fcntl, hashlib, json, mmap, os, re, resource, select, shutil, signal, socket, stat, struct, subprocess, sys, tempfile, termios, threading, time, tty

sys.path.insert(0, "/usr/lib/airlock")
import internet

HOME, WORK, UID, DISPLAY_UID = "/home/user", "/work", 1000, 1001
TRACE = "/sys/kernel/tracing"
EVENTS = {"sys_enter_openat": "open", "sys_enter_openat2": "open", "sys_enter_open": "open", "sys_enter_execve": "exec", "sys_enter_unlinkat": "delete",
          "sys_enter_unlink": "delete", "sys_enter_renameat2": "rename", "sys_enter_rename": "rename", "sys_enter_ptrace": "ptrace"}
NOISE = re.compile(r"^(/usr/(lib|lib64|share|bin)/|/lib|/etc/(ld\.so|nsswitch|passwd|group|host|resolv|localtime)|/proc/|/sys/|/dev/(null|urandom|tty)|/$)")
libc = ctypes.CDLL(None, use_errno=True)
wire_lock = threading.Lock()


def mount(kind, at, opts=""):
    os.makedirs(at, exist_ok=True)
    if libc.mount(kind.encode(), at.encode(), kind.encode(), 0, opts.encode()) != 0:
        raise OSError(ctypes.get_errno(), f"mount {at}")


kept, window = [], None


def send(**msg):
    """The serial port moves about a megabyte a second, so a big message stays in memory and only its address goes out."""
    line = json.dumps(msg).encode()
    if len(line) > 1 << 16:
        m = mmap.mmap(-1, len(line)); m[:] = line; kept.append(m)
        line = json.dumps({"pages": pages_of(m, len(line)), "size": len(line)}).encode()
    with wire_lock: wire.write(line + b"\n")


def pages_of(m, size):
    """Physical page numbers behind a mapping, pinned in memory."""
    at = ctypes.addressof((ctypes.c_char * size).from_buffer(m))
    for i in range(0, size, 4096): m[i] = m[i]           # fault every page in
    libc.mlock(ctypes.c_void_p(at), ctypes.c_size_t(size))
    n = (size + 4095) // 4096
    with open("/proc/self/pagemap", "rb") as p:
        p.seek(at // 4096 * 8); return [x & (1 << 55) - 1 for x in struct.unpack(f"<{n}Q", p.read(n * 8))]


def runs_of(pages):
    """Page numbers as [first, how many], because most of them are neighbours."""
    out = []
    for p in pages:
        if out and p == sum(out[-1]): out[-1][1] += 1
        else: out.append([p, 1])
    return out


def recv():
    line = wire.readline()
    if not line: power_off()
    return json.loads(line)


def power_off():
    libc.reboot(0x1234567)   # ends the VM
    time.sleep(60)


def freeze():
    """Stop here. The call returns once in every copy of the machine."""
    termios.tcdrain(wire.fileno())
    fd = os.open("/dev/port", os.O_WRONLY)
    os.pwrite(fd, b"\1", 0x510)
    os.close(fd)


def reseed(seed_hex):
    """Copies share the kernel's random state, so mix in fresh bytes from the host."""
    seed = bytes.fromhex(seed_hex)
    with open("/dev/urandom", "wb", 0) as r:
        fcntl.ioctl(r, 0x40085203, struct.pack("ii", len(seed) * 8, len(seed)) + seed)   # RNDADDENTROPY
        fcntl.ioctl(r, 0x5207)                                                           # RNDRESEEDCRNG


def pour(f, size, digest):
    """A big file. The serial port is far too slow for it, so the host writes it straight into our memory, a piece at a time."""
    global window
    window = window or mmap.mmap(-1, 16 << 20); have = hashlib.sha256(); send(type="window", runs=runs_of(pages_of(window, len(window))))
    while size > 0:
        n = recv()["filled"]; have.update(memoryview(window)[:n]); f.write(memoryview(window)[:n]); size -= n; send(type="next")
    if have.hexdigest() != digest: raise OSError("the file did not arrive whole")


def put_files(files):
    for path, b64 in files.items():
        path = os.path.normpath(os.path.join(WORK, path))
        d = os.path.dirname(path)
        missing = []
        while not os.path.isdir(d): missing.append(d); d = os.path.dirname(d)
        for d in reversed(missing): os.mkdir(d); os.chown(d, UID, UID)
        with open(path, "wb") as f:
            if isinstance(b64, str): f.write(base64.b64decode(b64))
            else: pour(f, *b64)
        os.chmod(path, 0o755 if path.startswith(WORK) else 0o600)
        os.chown(path, UID, UID)


# ---- what the program did, from the kernel's own trace ----

def trace_on():
    for e in EVENTS:
        p = f"{TRACE}/events/syscalls/{e}/enable"
        if os.path.exists(p): open(p, "w").write("1")


def read_trace(root_pid):
    """Events of the program and everything it started."""
    seen, out, family = set(), [], {root_pid}
    text = open(f"{TRACE}/trace", errors="replace").read()
    for line in text.splitlines():
        m = re.match(r"\s*(.+)-(\d+)\s+\[\d+\]\s+\S+\s+[\d.]+: (\w+)(.*)", line)
        if not m: continue
        pid, event, rest = int(m[2]), m[3], m[4]
        if event == "sched_process_fork":
            f = re.search(r" pid=(\d+) .*child_pid=(\d+)", rest)
            if f and int(f[1]) in family: family.add(int(f[2]))
            continue
        kind = EVENTS.get("sys_enter_" + event[4:] if event.startswith("sys_") and not event.startswith("sys_enter") else event)
        if pid not in family or not kind: continue
        q = re.findall(r'"([^"]*)"', rest)
        if not q and kind != "ptrace": continue
        what = " -> ".join(q) if kind == "rename" else (q[0] if q else "")
        if kind == "open":
            if NOISE.match(what): continue
            flags = re.search(r"flags: (0x[0-9a-f]+|[0-9a-f]+|[A-Z_|]+)", rest)
            fl = flags[1] if flags else "0"
            writes = any(x in fl for x in ("WRONLY", "RDWR", "CREAT")) if re.search("[G-Z]", fl) else int(fl, 16) & 0o103
            kind = "write" if writes else "read"
        if (kind, what) not in seen: seen.add((kind, what)); out.append([kind, what])
    return out


class Bait:
    """Which of the fake secrets were opened, by whatever path. The trace only has the words a program used, like "id_rsa"."""
    def __init__(self, paths):
        self.fd, self.paths = libc.inotify_init1(os.O_NONBLOCK), {}
        for p in paths: self.paths[libc.inotify_add_watch(self.fd, p.encode(), 0x20 | 0x80000000)] = p          # IN_OPEN, once each

    def opened(self):
        try: b = os.read(self.fd, 1 << 16)
        except BlockingIOError: return []
        at, seen = 0, {}
        while at < len(b): seen[self.paths.get(struct.unpack_from("i", b, at)[0])] = 1; at += 16 + struct.unpack_from("I", b, at + 12)[0]
        return [p for p in seen if p]


def snapshot_files():
    found = {}
    for top in (HOME, WORK, "/tmp", "/etc", "/var"):
        for d, _, fs in os.walk(top):
            for f in fs:
                p = os.path.join(d, f)
                try: st = os.lstat(p)
                except OSError: continue
                found[p] = (st.st_ctime_ns, st.st_size, st.st_ino)      # a program can set mtime back, not ctime
    return found


def read_file(path, limit):
    """The contents, or None if it is too big. A program may have swapped in a pipe or a link, so look at what was really opened."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with open(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode): return b""
        data = f.read(limit + 1) if st.st_size <= limit else None
    return data if data is not None and len(data) <= limit else None


# ---- screen and input: the host reads the frame buffer straight out of this machine's memory ----

class Screen:
    W, H = 1024, 720

    def __init__(self):
        os.makedirs("/run/fb", exist_ok=True); os.chown("/run/fb", DISPLAY_UID, DISPLAY_UID)
        os.makedirs("/tmp/.X11-unix", exist_ok=True); os.chmod("/tmp/.X11-unix", 0o1777)
        subprocess.Popen(["/usr/bin/Xvfb", ":0", "-screen", "0", f"{self.W}x{self.H}x24", "-fbdir", "/run/fb", "-nolisten", "tcp", "-ac", "-s", "0"],
                         user=DISPLAY_UID, group=DISPLAY_UID, extra_groups=[], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.x, self.t = ctypes.CDLL("libX11.so.6"), ctypes.CDLL("libXtst.so.6")
        self.x.XOpenDisplay.restype = ctypes.c_void_p
        self.x.XDefaultRootWindow.restype = ctypes.c_ulong
        for _ in range(200):
            self.d = self.x.XOpenDisplay(b":0")
            if self.d: break
            time.sleep(0.05)
        else: raise RuntimeError("the X server did not start")
        self.d = ctypes.c_void_p(self.d); self.root = ctypes.c_ulong(self.x.XDefaultRootWindow(self.d))
        self.handler = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)(lambda *_: 0)
        self.x.XSetErrorHandler(self.handler)           # windows vanish while we look at them
        self.x.XAutoRepeatOff(self.d)                   # the host's desktop already repeats held keys
        self.sized = set(); self.share()

    def share(self):
        f = open("/run/fb/Xvfb_screen0", "r+b"); size = os.fstat(f.fileno()).st_size
        self.map = mmap.mmap(f.fileno(), size); self.page = mmap.mmap(-1, 4096)
        head = struct.unpack(">25I", self.map[:100])     # XWD file header, big endian
        self.info = {"w": head[4], "h": head[5], "stride": head[12], "offset": head[0] + head[19] * 12}
        frames = pages_of(self.map, size)
        self.page[:4 + 4 * len(frames)] = struct.pack(f"<{len(frames) + 1}I", len(frames), *frames)
        libc.iopl(3); outl(0x514, pages_of(self.page, 4096)[0])

    def input(self, msg):
        if "move" in msg: self.t.XTestFakeMotionEvent(self.d, 0, int(msg["move"][0]), int(msg["move"][1]), ctypes.c_ulong(0))
        if "button" in msg: self.t.XTestFakeButtonEvent(self.d, int(msg["button"]), bool(msg["down"]), ctypes.c_ulong(0))
        if "key" in msg: self.t.XTestFakeKeyEvent(self.d, int(msg["key"]), bool(msg["down"]), ctypes.c_ulong(0))
        self.x.XFlush(self.d)

    def fill(self):
        """No window manager here: give each new top-level window the whole screen."""
        r, p, kids, n = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.POINTER(ctypes.c_ulong)(), ctypes.c_uint()
        if not self.x.XQueryTree(self.d, self.root, ctypes.byref(r), ctypes.byref(p), ctypes.byref(kids), ctypes.byref(n)): return
        for w in kids[:n.value]:
            a = (ctypes.c_byte * 256)()                  # XWindowAttributes: width@8 height@12 map_state@92 override_redirect@120
            if w in self.sized or not self.x.XGetWindowAttributes(self.d, ctypes.c_ulong(w), a): continue
            width, height = struct.unpack_from("<ii", bytes(a), 8)
            state, = struct.unpack_from("<i", bytes(a), 92); popup, = struct.unpack_from("<i", bytes(a), 120)
            if state != 2 or popup or width < 50 or height < 50: continue
            self.sized.add(w)
            self.x.XMoveResizeWindow(self.d, ctypes.c_ulong(w), 0, 0, self.W, self.H)
            self.x.XSetInputFocus(self.d, ctypes.c_ulong(w), 1, ctypes.c_ulong(0))
        if n.value: self.x.XFree(kids)
        self.x.XFlush(self.d)


def outl(port, value):
    """x86 `out`, as machine code: mov edx,edi; mov eax,esi; out dx,eax; ret"""
    code = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    code.write(b"\x89\xfa\x89\xf0\xef\xc3")
    ctypes.CFUNCTYPE(None, ctypes.c_uint, ctypes.c_uint)(ctypes.addressof(ctypes.c_char.from_buffer(code)))(port, value)


def others(pid):
    """What else the user has running. A program can blank its command line, but not its state."""
    out = []
    for d in filter(str.isdigit, os.listdir("/proc")):
        try:
            if int(d) == pid or os.stat(f"/proc/{d}").st_uid != UID: continue
            name, state = open(f"/proc/{d}/stat", errors="replace").read().split("(", 1)[1].rsplit(")", 1)
            if state.split()[0] not in "ZX": out.append(open(f"/proc/{d}/cmdline", errors="replace").read().replace("\0", " ").strip() or f"[{name}]")
        except OSError: pass
    return out


def prepare(order):
    """Something that has to happen first, like unpacking. Then the machine is frozen again, and every copy starts from here."""
    with tempfile.TemporaryFile() as said:             # not a pipe: something left running could hold that open
        p = subprocess.Popen(order["argv"], cwd=WORK, env={"HOME": HOME, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, user=UID, group=UID, extra_groups=[], start_new_session=True, stdin=subprocess.DEVNULL, stdout=said, stderr=subprocess.STDOUT)
        try: p.wait(order.get("timeout", 20))
        except subprocess.TimeoutExpired: p.kill(); p.wait()
        said.seek(0); out = said.read(8 << 20)
    while others(0): subprocess.run(["/usr/bin/pkill", "-KILL", "-u", str(UID)]); time.sleep(0.01)      # nothing from the unpacking gets to stay
    send(type="prepared", data=base64.b64encode(out).decode(), code=p.returncode); send(type="frozen"); freeze()
    order = recv(); reseed(order["seed"]); put_files(order.get("files", {})); return order


def lacking(name, cwd, path):
    """Follow #! lines, the way the kernel and env do, to something that isn't there. Returns its name and whether a file asked for it, or None if nothing is missing."""
    asked = False
    for _ in range(5):
        at = os.path.join(cwd, name) if "/" in name else shutil.which(name, path=path)
        if not at or not os.path.exists(at): return name, asked
        if not os.path.isfile(at): return None
        with open(at, "rb") as f: line = f.read(256).split(b"\n")[0].decode("latin1")
        if not line.startswith("#!"): return None
        name, *rest = re.split(r"[ \t]+", line[2:].strip(" \t"), maxsplit=1); asked = True
        if os.path.basename(name) == "env" and rest and os.path.exists(name):
            word = (rest[0][2:].split() or [""])[0] if rest[0].startswith("-S") else rest[0]          # with -S it's a list of words, without it the rest of the line is one name
            if not word or word[0] == "-" or "=" in word or rest[0].startswith("-S") and not re.fullmatch(r"[\w./+-]+", word): return None
            name = word
    return None


def why_not(argv, cwd, path, e=None):
    """In plain words, why this can't start. None if nothing we know of is in the way."""
    name = argv[0]; at = os.path.join(cwd, name)
    if gone := lacking(name, cwd, path):
        if not gone[1]: return f"there's no {'file' if '/' in name else 'program'} called {name} in this machine"
        if gone[0].endswith("\r"): return f"it has Windows line endings, so it asks for a program called {gone[0][:-1]} plus an invisible character. This repairs a file: sed -i 's/\\r$//' FILE"
        return f"it needs {gone[0]}, which this machine doesn't have"
    if e is None: return None
    if os.path.isdir(at): return f"{name} is a folder"
    if e.errno == errno.ENOEXEC: return f"{name} isn't a kind of program this machine can run"
    if e.errno == errno.ENOENT and os.path.isfile(at) and (m := re.search(rb"/[\w./+-]+\.so[\w.]*(?=\0)", open(at, "rb").read(4096))): return f"it needs {m[0].decode()}, which this machine doesn't have"
    return e.strerror or "the system refused"


def launch(argv, cwd, env):
    """Start the program, or tell the host why it can't start. Only this may say that something never started. The kernel stops the new program before its first
    instruction, and it stays stopped until the host has been told that it started. Whatever it takes over after that, it's too late to take that back."""
    def trace_me():
        if libc.ptrace(0, 0, None, None): raise OSError("ptrace")
    e = None; why = why_not(argv, cwd, env["PATH"])
    if not why:
        try: p = subprocess.Popen(argv, cwd=cwd, env=env, user=UID, group=UID, extra_groups=[], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=trace_me)
        except OSError as x: why = why_not(argv, cwd, env["PATH"], x)
    if why: send(type="unstarted", why=why); return None
    if not os.WIFSTOPPED(os.waitpid(p.pid, 0)[1]): raise RuntimeError("it got away")
    send(type="started"); termios.tcdrain(wire.fileno())
    if libc.ptrace(17, p.pid, None, None): raise OSError(ctypes.get_errno(), "ptrace")
    return p


def run(order):
    internet.quiet = order.get("quiet") is True
    before, bait = snapshot_files(), Bait(p for p in order.get("files", {}) if p.startswith(HOME))
    open(f"{TRACE}/trace", "w").close(); open(f"{TRACE}/tracing_on", "w").write("1")
    env = {"HOME": HOME, "USER": "user", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "dumb", "PYTHONUNBUFFERED": "1",
           "DISPLAY": ":0", "XDG_RUNTIME_DIR": "/tmp", **order.get("env", {})}
    start, deadline, p = time.monotonic(), order.get("timeout", 20), launch(order["argv"], order.get("cwd") or WORK, env)
    if not p: return
    os.set_blocking(p.stdout.fileno(), False)
    total, ended, reading, look, got, quiet = 0, None, True, 0, 0, 0          # got: bytes sent out so far; quiet: when that last changed
    while True:
        r, _, _ = select.select([wire] + [p.stdout] * reading, [], [], 0.02)
        if p.stdout in r:
            chunk = p.stdout.read(65536)
            if chunk == b"": reading = False
            elif chunk and total < 1 << 20: total += len(chunk); send(type="out", data=base64.b64encode(chunk).decode())
        msg = {}
        while wire in r or b"\n" in wire.b:                       # everything that has arrived, or keys lag and repeat
            r, msg = [], recv()
            if msg.get("finish"): break
            if msg.get("checkpoint"):
                send(type="frozen"); freeze()
                reseed(recv()["seed"]); start = time.monotonic()
            elif screen: screen.input(msg)
        if msg.get("finish"): break
        if screen and time.monotonic() > look: look = time.monotonic() + 0.1; screen.fill()
        if p.poll() is not None:
            now = time.monotonic(); ended = ended or now
            if internet.Flow.got != got: got, quiet = internet.Flow.got, now
            if not internet.busy() and not others(p.pid) or now - max(ended, quiet) > 2 or now - ended > 5: break      # what it left behind gets 2 more seconds, 5 if it keeps sending
        if time.monotonic() - start > deadline: break
    timed_out = p.poll() is None
    open(f"{TRACE}/tracing_on", "w").write("0")
    left, opened = others(p.pid), bait.opened(); internet.making.acquire()
    os.kill(-1, signal.SIGSTOP)                            # hold everything still while we and the host look
    end = time.monotonic() + 3
    if internet.talking: got = -1                          # a thread may hold bytes it has read and not noted yet, so look twice
    while time.monotonic() < end and (internet.unread() or internet.Flow.got != got): got = internet.Flow.got; time.sleep(0.02)
    for f in list(internet.Flow.all): f.report()           # packets, and connections that are still open
    after, changed, room = snapshot_files(), {}, 8 << 20
    for path, sig in after.items():
        if before.get(path) != sig:
            try: data = read_file(path, room)
            except OSError: data = b""
            room -= len(data or b"")
            changed[path] = {"new": path not in before, "data": None if data is None else base64.b64encode(data).decode()}
    send(type="done", code=None if timed_out else p.returncode, timed_out=timed_out, events=read_trace(p.pid), opened=opened, told=internet.Flow.told + internet.asked, changed=changed, deleted=[x for x in before if x not in after], still_running=left, pid=p.pid, pids=[int(d) for d in os.listdir("/proc") if d.isdigit()])
    select.select([wire], [], [], 5)                       # the host takes its own look before we switch off


screen = None
try:
    mount("devtmpfs", "/dev"); mount("proc", "/proc"); mount("sysfs", "/sys"); mount("tracefs", TRACE)
    mount("tmpfs", "/tmp", "mode=1777"); mount("tmpfs", "/dev/shm", "mode=1777"); mount("devpts", "/dev/pts", "ptmxmode=0666")
    for d in (HOME, WORK): os.makedirs(d, exist_ok=True); os.chown(d, UID, UID)
    wire = open(os.open("/dev/ttyS1", os.O_RDWR | os.O_NOCTTY), "r+b", buffering=0)
    tty.setraw(wire.fileno())
    class Lines:                                                         # buffered reads, unbuffered writes
        def __init__(s, f): s.f, s.b = f, b""
        def fileno(s): return s.f.fileno()
        def write(s, d):
            d = memoryview(d)
            while d: d = d[os.write(s.f.fileno(), d):]
        def readline(s):
            while b"\n" not in s.b:
                c = os.read(s.f.fileno(), 65536)
                if not c: return b""
                s.b += c
            line, _, s.b = s.b.partition(b"\n"); return line
    wire = Lines(wire)
    resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))                 # inherited; root is exempt, a fork bomb is not
    internet.start(send)
    socket.sethostname("laptop")                                         # a machine without a name is easy to spot, and lookups that use it fail
    if os.path.exists(p := "/proc/sys/kernel/io_uring_disabled"): open(p, "w").write("2")      # files opened that way would not be in the trace
    os.sched_setscheduler(0, os.SCHED_RR | os.SCHED_RESET_ON_FORK, os.sched_param(1))      # a busy program can't starve us
    open("/run/airlock", "w").close()                                    # lets examples check where they are
    open(f"{TRACE}/buffer_size_kb", "w").write("8192")
    open(f"{TRACE}/events/sched/sched_process_fork/enable", "w").write("1"); trace_on()
    open(f"{TRACE}/tracing_on", "w").write("0")
    subprocess.run(["/usr/bin/python3", "-c", "import json,socket,subprocess"], check=True)   # warm the page cache
    if os.path.exists("/usr/bin/Xvfb"): screen = Screen()
    init_task = next((int(l.split()[0], 16) for l in open("/proc/kallsyms") if l.endswith(" init_task\n")), 0)      # the host's copy of this is often readable by root only
    time.sleep(0.3)
    freeze()
    order = recv(); reseed(order["seed"]); put_files(order.get("files", {}))
    while order.get("prepare"): order = prepare(order)
    send(type="ready", screen=screen and screen.info, init_task=init_task)      # sent before the program starts, so it can't have touched this
    run(order)
except BaseException:
    import traceback
    traceback.print_exc()
    try: send(type="crash", error=traceback.format_exc())
    except Exception: pass
time.sleep(0.2)
power_off()
