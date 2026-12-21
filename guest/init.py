#!/usr/bin/python3 -I
"""PID 1 inside the airlock. Boots, freezes, and after every wake does what the host asks.

It talks to the host over the second serial port, one JSON object per line. The program under test runs
as an ordinary user, with a fake home, a fake internet and kernel tracing on.
"""
import base64, ctypes, fcntl, json, mmap, os, re, resource, select, signal, socket, ssl, stat, struct, subprocess, termios, threading, time, tty

HOME, WORK, UID, DISPLAY_UID = "/home/user", "/work", 1000, 1001
TRACE = "/sys/kernel/tracing"
EVENTS = {"sys_enter_openat": "open", "sys_enter_open": "open", "sys_enter_execve": "exec", "sys_enter_unlinkat": "delete",
          "sys_enter_unlink": "delete", "sys_enter_renameat2": "rename", "sys_enter_rename": "rename", "sys_enter_connect": "connect",
          "sys_enter_ptrace": "ptrace"}
NOISE = re.compile(r"^(/usr/(lib|lib64|share|bin)/|/lib|/etc/(ld\.so|nsswitch|passwd|group|host|resolv|localtime)|/proc/|/sys/|/dev/(null|urandom|tty)|/$)")
libc = ctypes.CDLL(None, use_errno=True)
wire_lock = threading.Lock()


def sh(*a): subprocess.run(a, check=True)


def mount(kind, at, opts=""):
    os.makedirs(at, exist_ok=True)
    if libc.mount(kind.encode(), at.encode(), kind.encode(), 0, opts.encode()) != 0:
        raise OSError(ctypes.get_errno(), f"mount {at}")


kept = []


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


def put_files(files):
    for path, b64 in files.items():
        path = os.path.normpath(os.path.join(WORK, path))
        d = os.path.dirname(path)
        missing = []
        while not os.path.isdir(d): missing.append(d); d = os.path.dirname(d)
        for d in reversed(missing): os.mkdir(d); os.chown(d, UID, UID)
        with open(path, "wb") as f: f.write(base64.b64decode(b64))
        os.chmod(path, 0o755 if path.startswith(WORK) else 0o600)
        os.chown(path, UID, UID)


# ---- fake internet: every address is local, every name resolves, every byte is reported to the host ----

names = {}   # fake ip -> name the program asked for


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 53))
    while True:
        q, peer = s.recvfrom(1500)
        try:
            i, labels = 12, []
            while q[i]: labels.append(q[i + 1:i + 1 + q[i]].decode("latin1")); i += q[i] + 1
            name, qtype = ".".join(labels), struct.unpack(">H", q[i + 1:i + 3])[0]
        except (IndexError, struct.error): continue
        ip = next((k for k, v in names.items() if v == name), None)
        if not ip:
            ip = f"198.18.{len(names) // 250}.{len(names) % 250 + 1}"; names[ip] = name
            send(type="dns", name=name)
        answer = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip) if qtype == 1 else b""
        s.sendto(q[:2] + b"\x81\x80\0\1" + struct.pack(">H", bool(answer)) + b"\0\0\0\0" + q[12:i + 5] + answer, peer)


CA, making, contexts = "/run/tls", threading.Lock(), {}


def identity(name):
    """A certificate for whatever name was asked for, signed by an authority that only this machine trusts, so encrypted connections open up too."""
    name = name if re.fullmatch(r"[\w.:-]{1,64}", name or "") else "unknown"
    with making:                                                         # the end of a run waits for this, or the helper would look like a stray root process
        if name not in contexts:
            kind = "IP" if re.fullmatch(r"[\d.]+", name) else "DNS"
            subprocess.run(["/usr/bin/openssl", "req", "-x509", "-new", "-key", f"{CA}/site", "-CA", f"{CA}/ca", "-CAkey", f"{CA}/key", "-subj", f"/CN={name}", "-days", "30", "-addext", f"subjectAltName={kind}:{name}",
                            "-out", f"{CA}/{len(contexts)}"], check=True, stderr=subprocess.DEVNULL)
            x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(f"{CA}/{len(contexts)}", f"{CA}/site"); contexts[name] = x
        return contexts[name]


def trust_ourselves():
    os.makedirs(CA, 0o700, exist_ok=True); open(f"{CA}/conf", "w").write("[req]\ndistinguished_name=dn\n[dn]\n"); os.environ["OPENSSL_CONF"] = f"{CA}/conf"
    for k in ("key", "site"): sh("/usr/bin/openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{CA}/{k}")
    sh("/usr/bin/openssl", "req", "-x509", "-new", "-key", f"{CA}/key", "-subj", "/CN=Airlock", "-days", "30", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-out", f"{CA}/ca")
    for p in ("/etc/pki/tls/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", ssl.get_default_verify_paths().openssl_cafile):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f: f.write(open(f"{CA}/ca", "rb").read())


def opened(c, ip):
    """The connection with its encryption taken off, if it has any and the program accepts our certificate."""
    if not os.path.exists(f"{CA}/ca") or c.recv(1, socket.MSG_PEEK) != b"\x16": return c
    base = identity(ip)
    def pick(s, name, _): s.context = identity(name) if name else base
    base.sni_callback = pick
    return base.wrap_socket(c, server_side=True)


class Flow:
    """One connection. We answer, but never stop listening while the program could still send something."""
    all, listeners, lock, got = [], [], threading.Lock(), 0

    def __init__(self, c):
        self.c, self.data, self.full = c, bytearray(), False
        self.ip, self.port = c.getsockname(); Flow.all.append(self)

    def read(self):
        c, said_bye = self.c, False
        def answer():                                             # "that was all from us": programs that wait for the end carry on
            if re.match(rb"[A-Z]+ \S+ HTTP/", self.data): c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            socket.socket.shutdown(c, socket.SHUT_WR)
        try:
            c.settimeout(2)
            try: self.c = c = opened(c, self.ip)
            except TimeoutError: said_bye = True; answer()        # quiet so far; whatever comes later is still recorded
            while True:
                try: chunk = c.recv(65536)
                except TimeoutError: chunk = None
                if chunk == b"": break
                if chunk:
                    room = min((8 << 20) - len(self.data), (64 << 20) - Flow.got); self.full |= len(chunk) > room
                    self.data += chunk[:max(room, 0)]; Flow.got += len(chunk)
                if said_bye: continue
                end = self.data.find(b"\r\n\r\n", 0, 65536) + 4; m = re.search(rb"(?i)content-length: *(\d{1,12})", self.data[:end]) if end > 3 else None
                if chunk is None or end > 3 and len(self.data) - end >= (int(m[1]) if m else 0): said_bye = True; answer()
        except OSError: pass
        self.report()
        try: c.close()
        except OSError: pass

    def report(self):
        with Flow.lock:
            if self not in Flow.all: return
            Flow.all.remove(self)
        send(type="sent", host=names.get(self.ip, self.ip), port=self.port, data=base64.b64encode(self.data).decode(), full=self.full)

    @staticmethod
    def waiting():
        """Is there anything a program sent that we haven't read yet?"""
        if select.select(Flow.listeners, [], [], 0)[0]: return True
        for f in list(Flow.all):
            try:
                if struct.unpack("i", fcntl.ioctl(f.c.fileno(), termios.FIONREAD, b"\0" * 4))[0]: return True
            except OSError: pass                                  # just closed, or wrapped in TLS
        return False


def tcp(port):
    s = socket.create_server(("0.0.0.0", port), backlog=64); Flow.listeners.append(s)
    while True: threading.Thread(target=Flow(s.accept()[0]).read, daemon=True).start()


def refused(text):
    """Connections to ports we don't listen on, from the kernel probe. The program and its children only, like the rest of the trace."""
    out = []
    for ip, port in re.findall(r"airlock_connect: .*ip=(\d+) port=(\d+)", text):
        ip, port = socket.inet_ntoa(struct.pack("<I", int(ip))), socket.ntohs(int(port)); at = f"{names.get(ip, ip)}:{port}"
        if port not in PORTS and port != 53 and at not in out: out.append(at)
    return out[:200]


PORTS = [21, 22, 25, 80, 443, 587, 1337, 3000, 4444, 5000, 6667, 8000, 8080, 8443, 9001, 31337]


# ---- what the program did, from the kernel's own trace ----

def trace_on():
    for e in EVENTS:
        p = f"{TRACE}/events/syscalls/{e}/enable"
        if os.path.exists(p): open(p, "w").write("1")
    try:
        with open(f"{TRACE}/kprobe_events", "w") as f: f.write("p:airlock_connect tcp_v4_connect ip=+4(%si):u32 port=+2(%si):u16")
        with open(f"{TRACE}/events/kprobes/airlock_connect/enable", "w") as f: f.write("1")
    except OSError as e: print("airlock: this kernel can't show refused connections:", e)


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
        if kind == "connect": continue          # the fake internet sees these in more detail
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


def run(order):
    before = snapshot_files()
    open(f"{TRACE}/trace", "w").close(); open(f"{TRACE}/tracing_on", "w").write("1")
    env = {"HOME": HOME, "USER": "user", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "dumb", "PYTHONUNBUFFERED": "1",
           "DISPLAY": ":0", "XDG_RUNTIME_DIR": "/tmp", **order.get("env", {})}
    start, deadline = time.monotonic(), order.get("timeout", 20)
    p = subprocess.Popen(order["argv"], cwd=WORK, env=env, user=UID, group=UID, extra_groups=[], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    os.set_blocking(p.stdout.fileno(), False)
    total, ended, reading, look, got, quiet = 0, None, True, 0, 0, 0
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
            if Flow.waiting() or Flow.got != got: got, quiet = Flow.got, now
            if now - max(ended, quiet) > 0.2 or now - ended > 5: break      # let the fake internet finish reading
        if time.monotonic() - start > deadline: break
    timed_out = p.poll() is None
    open(f"{TRACE}/tracing_on", "w").write("0")
    left = []
    for d in filter(str.isdigit, os.listdir("/proc")):
        try:
            if os.stat(f"/proc/{d}").st_uid == UID and int(d) != p.pid:
                left.append(open(f"/proc/{d}/cmdline").read().replace("\0", " ").strip())
        except OSError: pass
    making.acquire()
    os.kill(-1, signal.SIGSTOP)                            # hold everything still while we and the host look
    end = time.monotonic() + 3
    while time.monotonic() < end and Flow.waiting(): time.sleep(0.02)
    for f in list(Flow.all): f.report()                    # connections that are still open
    after, changed, room = snapshot_files(), {}, 8 << 20
    for path, sig in after.items():
        if before.get(path) != sig:
            try: data = read_file(path, room)
            except OSError: data = b""
            room -= len(data or b"")
            changed[path] = {"new": path not in before, "data": None if data is None else base64.b64encode(data).decode()}
    send(type="done", code=None if timed_out else p.returncode, timed_out=timed_out, events=read_trace(p.pid), refused=refused(open(f"{TRACE}/trace", errors="replace").read()),
         changed=changed, deleted=[x for x in before if x not in after], still_running=[x for x in left if x], pid=p.pid, pids=[int(d) for d in os.listdir("/proc") if d.isdigit()])
    select.select([wire], [], [], 5)                       # the host takes its own look before we switch off


screen = None
try:
    mount("devtmpfs", "/dev"); mount("proc", "/proc"); mount("sysfs", "/sys"); mount("tracefs", TRACE)
    mount("tmpfs", "/tmp", "mode=1777"); mount("tmpfs", "/dev/shm", "mode=1777"); mount("devpts", "/dev/pts", "ptmxmode=0666")
    for d in (HOME, WORK): os.makedirs(d, exist_ok=True); os.chown(d, UID, UID)
    sh("/usr/bin/ip", "link", "set", "lo", "up")
    sh("/usr/bin/ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo")   # every address on earth is this machine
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
    if os.path.exists("/usr/bin/openssl"): trust_ourselves()
    threading.Thread(target=dns, daemon=True).start()
    for port in PORTS: threading.Thread(target=tcp, args=(port,), daemon=True).start()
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
    send(type="ready", screen=screen and screen.info, init_task=init_task)      # sent before the program starts, so it can't have touched this
    run(order)
except BaseException:
    import traceback
    traceback.print_exc()
    try: send(type="crash", error=traceback.format_exc())
    except Exception: pass
time.sleep(0.2)
power_off()
