"""The fake internet inside the airlock. Every address on earth is this machine, every name resolves, every port answers, and every byte a program sends is kept for the report."""
import base64, ctypes, fcntl, ipaddress, os, re, select, socket, ssl, struct, subprocess, termios, threading

libc = ctypes.CDLL(None, use_errno=True)
send = None                  # how to tell the host something, set by start()
listeners, names, addresses = [], {}, {}          # names: fake ip -> the name the program asked for; addresses: the other way round


def dual(kind):
    """A socket for IPv4 and IPv6 at once."""
    s = socket.socket(socket.AF_INET6, kind); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); listeners.append(s); return s


def plain(ip):
    """::ffff:1.2.3.4 is how such a socket writes 1.2.3.4"""
    a = ipaddress.ip_address(ip.partition("%")[0]); return str(getattr(a, "ipv4_mapped", None) or a)


def every_port(tcp, udp):
    """Hand each new connection and packet, whatever its address and port, to these two sockets. The kernel runs this small BPF program where it would look
    for a listener. It leaves loopback alone, so a program can still run servers of its own, and UDP port 53, which dns() answers."""
    def bpf(cmd, *parts):
        attr = b"".join(parts).ljust(128, b"\0"); r = libc.syscall(321, cmd, attr, len(attr))
        if r < 0: raise OSError(ctypes.get_errno(), f"bpf({cmd})")
        return r
    here = lambda data: struct.pack("<Q", ctypes.addressof(kept.setdefault(len(kept), ctypes.create_string_buffer(data, max(len(data), 1))))); kept = {}
    both = bpf(0, struct.pack("<5I", 15, 4, 8, 2, 0))                                       # a SOCKMAP: 0 is tcp, 1 is udp
    for i, s in enumerate((tcp, udp)): bpf(2, struct.pack("<II", both, 0), here(struct.pack("<I", i)), here(struct.pack("<Q", s.fileno())))
    LOAD, STORE, SET, COPY, ADD, AND, OR, EQ, NE, CALL, EXIT = 0x61, 0x63, 0xb7, 0xbf, 0x07, 0x57, 0x4f, 0x15, 0x55, 0x85, 0x95
    code = [(COPY, 6, 1),                                                                   # r6: the lookup, a struct bpf_sk_lookup
            (LOAD, 2, 6, 40), (AND, 2, 0, 0, 255), (EQ, 2, 0, "out", 127),                  # 127.x.x.x
            (LOAD, 2, 6, 44), (LOAD, 3, 6, 48), (OR, 2, 3), (LOAD, 3, 6, 52), (OR, 2, 3), (NE, 2, 0, 2, 0), (LOAD, 2, 6, 56), (EQ, 2, 0, "out", 1 << 24),      # ::1
            (SET, 3, 0, 0, 0), (LOAD, 2, 6, 12), (NE, 2, 0, 3, 17), (SET, 3, 0, 0, 1), (LOAD, 2, 6, 60), (EQ, 2, 0, "out", 53),                                  # r3: is it UDP?
            (STORE, 10, 3, -4), (0x18, 1, 1, 0, both), (0,), (COPY, 2, 10), (ADD, 2, 0, 0, -4), (CALL, 0, 0, 0, 1), (EQ, 0, 0, "out", 0),                        # r0 = both[r3]
            (COPY, 7, 0), (COPY, 1, 6), (COPY, 2, 7), (SET, 3, 0, 0, 0), (CALL, 0, 0, 0, 124),                                                                # bpf_sk_assign(lookup, r0, 0)
            (COPY, 1, 7), (CALL, 0, 0, 0, 86), (SET, 0, 0, 0, 1), (EXIT,)]                                                                                      # bpf_sk_release
    out = len(code) - 2; raw = b""
    for at, (op, dst, src, jump, value) in enumerate((*i, 0, 0, 0, 0)[:5] for i in code): raw += struct.pack("<BBhi", op, dst | src << 4, out - at - 1 if jump == "out" else jump, value)
    prog = bpf(5, struct.pack("<II", 30, len(raw) // 8), here(raw), here(b"MIT\0"), bytes(44), struct.pack("<I", 36))      # BPF_PROG_TYPE_SK_LOOKUP
    bpf(28, struct.pack("<4I", prog, os.open("/proc/self/ns/net", os.O_RDONLY), 36, 0))      # stays for as long as we do


# ---- what was sent ----

class Flow:
    """Everything one connection sent, or all packets to one place."""
    all, lock, got, told = [], threading.Lock(), 0, 0

    def __init__(self, ip, port): self.ip, self.port, self.data, self.full = plain(ip), port, bytearray(), False; self.size = 1; Flow.all.append(self)      # an empty connection counts for one: where it goes can spell something too

    def add(self, chunk):
        room = max(0, min((8 << 20) - len(self.data), (64 << 20) - Flow.got)); self.full |= len(chunk) > room
        self.data += chunk[:room]; Flow.got += len(chunk); self.size += len(chunk)

    def report(self):
        with Flow.lock:
            if self not in Flow.all: return
            Flow.told += self.size
            if not quiet: send(type="sent", host=names.get(self.ip, self.ip), port=self.port, data=base64.b64encode(self.data).decode(), full=self.full)
            Flow.all.remove(self)                              # last, so whoever finds it gone knows the host has it


hands, talking = set(), set()          # threads holding something they just took from the kernel; connections that are open


def unread():
    """Has a program sent anything that isn't in a Flow yet? The order matters: a thread raises its hand before it takes something from a socket."""
    if select.select(listeners, [], [], 0)[0] or hands: return True
    for c in list(talking):
        try:
            if not c.ready or struct.unpack("i", fcntl.ioctl(c.c.fileno(), termios.FIONREAD, b"\0" * 4))[0]: return True
        except (OSError, ValueError): pass                        # just closed
    return False


def busy(): return unread() or bool(talking)


def taking(s):
    """Wait for something, with our hand up from before it is taken until the caller comes back for more."""
    me = threading.get_ident()
    while True:
        hands.discard(me); select.select([s], [], []); hands.add(me); yield


# ---- packets ----

def packets(s):
    """(data, who sent it, address and port it was meant for)"""
    s.setsockopt(socket.IPPROTO_IPV6, 74, 1); s.setsockopt(socket.IPPROTO_IP, 20, 1)           # RECVORIGDSTADDR, v6 and v4
    for _ in taking(s):
        data, extra, _, peer = s.recvmsg(65536, 256); ip, port = "0.0.0.0", 0
        if peer[1] == 53: continue                                    # our own answer, to someone who already left
        for _, kind, a in extra:
            if kind == 20: port, ip = struct.unpack(">H", a[2:4])[0], socket.inet_ntoa(a[4:8])
            if kind == 74: port, ip = struct.unpack(">H", a[2:4])[0], socket.inet_ntop(socket.AF_INET6, a[8:24])
        yield data, peer, ip, port


places = {}


def keep_packet(data, ip, port):
    if (ip, port) not in places: places[ip, port] = Flow(ip, port)
    places[ip, port].add(data)


def udp(s):
    for data, _, ip, port in packets(s): keep_packet(data, ip, port)


quiet = False      # when only the amount matters, as in Session.prove, the details stay here: a message costs more than the connection it describes
asked = 0          # bytes of names looked up, repeats too: each name is reported once, but which one comes next can spell something


def dns(s):
    global asked
    for q, peer, ip, port in packets(s):
        try:
            i, labels = 12, []
            while q[i]: labels.append(q[i + 1:i + 1 + q[i]].decode("latin1")); i += q[i] + 1
            name, (qtype,) = ".".join(labels), struct.unpack(">H", q[i + 1:i + 3])
        except (IndexError, struct.error): keep_packet(q, ip, port); continue        # not a question, but it did leave
        if q[i + 5:] and not (len(q) == i + 16 and q[i + 5:i + 8] == b"\0\0\x29"): keep_packet(q[i + 5:], ip, port)      # a question with luggage, other than the usual list of options
        asked += len(name)
        if name not in addresses:
            n = len(addresses) % 130000; addresses[name] = f"198.{18 + (n >> 16)}.{n >> 8 & 255}.{n & 255}"; names[addresses[name]] = name
            if not quiet: send(type="dns", name=name)
        answer = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(addresses[name]) if qtype == 1 else b""
        try: s.sendto(q[:2] + b"\x81\x80\0\1" + struct.pack(">H", bool(answer)) + b"\0\0\0\0" + q[12:i + 5] + answer, peer)
        except OSError: pass


# ---- encryption: the machine trusts a certificate authority made at boot, so we can open it ----

CA, making, contexts = "/run/tls", threading.Lock(), {}


def identity(name):
    """A certificate for whatever name was asked for."""
    name = name if re.fullmatch(r"[\w.:-]{1,64}", name or "") else "unknown"
    with making:                                                         # the end of a run waits for this, or the helper would look like a stray root process
        if name not in contexts:
            kind = "IP" if re.fullmatch(r"[\d.]+|.*:.*", name) else "DNS"
            subprocess.run(["/usr/bin/openssl", "req", "-x509", "-new", "-key", f"{CA}/site", "-CA", f"{CA}/ca", "-CAkey", f"{CA}/key", "-subj", "/CN=site", "-days", "30", "-addext", f"subjectAltName={kind}:{name}",
                            "-out", f"{CA}/{len(contexts)}"], check=True, stderr=subprocess.DEVNULL)
            x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(f"{CA}/{len(contexts)}", f"{CA}/site"); contexts[name] = x
        return contexts[name]


def trust_ourselves():
    sh = lambda *a: subprocess.run(["/usr/bin/openssl", *a], check=True)
    os.makedirs(CA, 0o700, exist_ok=True); open(f"{CA}/conf", "w").write("[req]\ndistinguished_name=dn\n[dn]\n"); os.environ["OPENSSL_CONF"] = f"{CA}/conf"
    for k in ("key", "site"): sh("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{CA}/{k}")
    sh("req", "-x509", "-new", "-key", f"{CA}/key", "-subj", "/CN=Airlock", "-days", "30", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-out", f"{CA}/ca")
    for p in ("/etc/pki/tls/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", ssl.get_default_verify_paths().openssl_cafile):
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f: f.write(open(f"{CA}/ca", "rb").read())


# ---- connections ----

GREET, SECURE = (21, 25, 587, 2525, 465, 990), (465, 990)          # mail and file servers speak first, on the last two after encrypting
SAY = {b"EHLO": b"250-ok\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN", b"DATA": b"354 go", b"QUIT": b"221 bye", b"STAR": b"220 go", b"USER": b"331 ok", b"PASS": b"230 ok", b"PWD": b'257 "/"', b"MKD": b'257 "/"',
       b"SYST": b"215 UNIX", b"FEAT": b"211 ok", b"TYPE": b"200 ok", b"OPTS": b"200 ok", b"PBSZ": b"200 ok", b"PROT": b"200 ok", b"EPSV": b"229 ok (|||40000|)", b"NOOP": b"200 ok",
       b"STOR": b"150 go\r\n226 ok", b"APPE": b"150 go\r\n226 ok", b"RETR": b"150 go\r\n226 ok", b"LIST": b"150 go\r\n226 ok", b"NLST": b"150 go\r\n226 ok"}


class Connection:
    """One TCP connection. We answer, but never stop listening while the program could still send something."""

    def __init__(self, c):
        ip, port = c.getsockname()[:2]; self.c, self.flow, self.clerk = c, Flow(ip, port), port in GREET
        self.line, self.login, self.letter = b"", 0, False; self.ready = False; talking.add(self)      # ready: past the greeting, so what is unread can be counted

    def encrypt(self):
        base = identity(self.flow.ip)
        def pick(s, name, _): s.context = identity(name) if name else base
        base.sni_callback = pick; self.c = base.wrap_socket(self.c, server_side=True)

    def bye(self):
        """That was all from us. Programs that wait for the end carry on, and we still listen."""
        if re.match(rb"[A-Z]+ \S+ HTTP/", self.flow.data): self.c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        socket.socket.shutdown(self.c, socket.SHUT_WR)

    def reply(self, chunk):
        """Play a mail or file server, one line at a time, so clients that wait for an answer go on to send what they came to send."""
        *lines, self.line = (self.line + chunk).split(b"\n"); self.line = self.line[-65536:]
        for l in lines:
            l = l.rstrip(b"\r"); verb = l.split(b" ")[0][:4].upper(); ip = self.flow.ip
            if self.letter:
                if l != b".": continue
                self.letter, say = False, b"250 ok"
            elif self.login: self.login -= 1; say = b"334 " if self.login else b"235 ok"
            elif l.upper().startswith(b"AUTH TLS"): say = b"234 go"
            elif verb == b"AUTH": self.login = 0 if b"PLAIN " in l.upper() else 1 if len(l.split()) > 2 or b"PLAIN" in l.upper() else 2; say = b"334 " if self.login else b"235 ok"
            elif verb == b"PASV": say = b"227 ok (%s,156,64)" % (ip if "." in ip else "203.0.113.1").replace(".", ",").encode()
            else: say = SAY.get(verb, b"250 ok"); self.letter = verb == b"DATA"
            self.c.sendall(say + b"\r\n")
            if say in (b"220 go", b"234 go"): self.encrypt()

    def read(self):
        flow, done = self.flow, False
        try:
            self.c.settimeout(2); tls = os.path.exists(f"{CA}/ca")
            if self.clerk:
                if flow.port in SECURE and tls: self.encrypt()
                self.c.sendall(b"220 ok\r\n")
            else:
                try:
                    if self.c.recv(1, socket.MSG_PEEK) == b"\x16" and tls: self.encrypt()
                except TimeoutError: done = True; self.bye()                      # quiet so far; whatever comes later is still recorded
            while True:
                self.ready = True
                try: chunk = self.c.recv(65536)
                except TimeoutError: chunk = None
                if chunk == b"": break
                if chunk: flow.add(chunk)
                if self.clerk: self.reply(chunk or b""); continue
                if done: continue
                end = flow.data.find(b"\r\n\r\n", 0, 65536) + 4; m = re.search(rb"(?i)content-length: *(\d{1,12})", flow.data[:end]) if end > 3 else None
                whole = flow.data.endswith(b"0\r\n\r\n") if re.search(rb"(?i)transfer-encoding: *chunked", flow.data[:end]) else len(flow.data) - end >= (int(m[1]) if m else 0)
                if chunk is None or end > 3 and whole: done = True; self.bye()
        except (OSError, subprocess.SubprocessError): pass
        flow.report()
        try: self.c.close()
        except OSError: pass
        talking.discard(self)


def tcp(s):
    for _ in taking(s): threading.Thread(target=Connection(s.accept()[0]).read, daemon=True).start()


def start(tell):
    global send
    send = tell
    for a in (["link", "set", "lo", "up"], ["route", "add", "local", "0.0.0.0/0", "dev", "lo"], ["-6", "route", "add", "local", "::/0", "dev", "lo"]): subprocess.run(["/usr/bin/ip", *a], check=True)
    if os.path.exists("/usr/bin/openssl"): trust_ourselves()
    t, u, d = dual(socket.SOCK_STREAM), dual(socket.SOCK_DGRAM), dual(socket.SOCK_DGRAM)
    d.bind(("::", 53)); u.bind(("::", 1)); t.bind(("::", 1)); t.listen(1024); u.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)      # SO_RCVBUFFORCE
    every_port(t, u)
    for f, s in ((tcp, t), (udp, u), (dns, d)): threading.Thread(target=f, args=(s,), daemon=True).start()
