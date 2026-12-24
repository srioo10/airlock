#!/usr/bin/python3
"""airlock: run something you don't trust in a throwaway Linux machine and see what it tried to do.

    ./airlock.py ./exploit.py arg1 arg2
    ./airlock.py tool.zip                      a folder or an archive: tries every program in it
    ./airlock.py ./tool python3 main.py        runs a command inside the folder
    ./airlock.py gate                          checks your downloads before you can open them
    ./airlock.py --keep out/ -- bash -c 'curl http://example.com | sh'
"""
import argparse, base64, bz2, contextlib, copy, fcntl, hashlib, json, lzma, os, re, secrets, shutil, socket, subprocess, struct, sys, tempfile, threading, time, zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import habits, outside

ROOT = Path(__file__).resolve().parent
VMM, IMAGE, LINE_MAX, RUN_MAX = ROOT / "build/vmm", ROOT / "build/root.img", 32 << 20, 128 << 20
KERNEL = os.environ.get("AIRLOCK_KERNEL", f"/lib/modules/{os.uname().release}/vmlinuz")


class Machine:
    """A booted Linux, frozen. Each World taken from it is an independent copy.

    warm=True shares one machine between commands: the first call boots it, later calls start in milliseconds,
    and it switches itself off after half an hour without use."""

    def __init__(self, ram_mb=3072, timeout=3600, warm=False, image=IMAGE):
        self.proc, self.warm = None, warm
        if not warm:
            self.dir = tempfile.mkdtemp(prefix="airlock-"); self.sock = f"{self.dir}/0"
            try: return self._boot(ram_mb, timeout, image)
            except BaseException: self.close(); raise
        stamp = hashlib.sha256(repr([(str(p), os.stat(p).st_mtime_ns) for p in (VMM, image, KERNEL)] + [ram_mb]).encode()).hexdigest()[:12]
        self.dir = f"{os.environ.get('XDG_RUNTIME_DIR') or tempfile.gettempdir()}/airlock-{os.getuid()}-{stamp}"
        os.makedirs(self.dir, 0o700, exist_ok=True)
        if os.stat(self.dir).st_uid != os.getuid(): raise RuntimeError(f"{self.dir} belongs to someone else")
        self.sock = f"{self.dir}/0"
        with open(f"{self.dir}/lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not self._alive(): self._boot(ram_mb, timeout, image, ["-w", "1800"])
            self.proc = None                          # not ours to stop

    def _alive(self):
        try: pid = int(Path(f"{self.dir}/pid").read_text()); return os.path.exists(self.sock) and os.readlink(f"/proc/{pid}/exe") == str(VMM)
        except (OSError, ValueError): return False

    def _boot(self, ram_mb, timeout, image, extra=()):
        Path(self.sock).unlink(missing_ok=True)
        if not VMM.exists() or not Path(image).exists(): raise RuntimeError("run `make` first")
        with open(f"{self.dir}/console", "w+b") as log:
            self.proc = subprocess.Popen([str(VMM), "-k", KERNEL, "-i", str(image), "-s", self.sock, "-m", str(ram_mb), "-t", str(timeout), *extra],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            while not os.path.exists(self.sock):
                if self.proc.poll() is not None:
                    log.seek(0); raise RuntimeError("the machine did not boot:\n" + log.read().decode(errors="replace")[-2000:])
                time.sleep(0.01)
        Path(f"{self.dir}/pid").write_text(str(self.proc.pid))

    def world(self): return World(self.sock, self.dir)

    def close(self):
        if self.proc: self.proc.kill(); self.proc.wait()
        if self.proc or not self.warm: shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


class World:
    """One running copy. Iterate it for messages. After a 'frozen' message, fork() gives copies of that moment."""

    def __init__(self, sock, tmp):
        self.tmp, name = tmp, f"{tmp}/{secrets.token_hex(6)}"
        self.next, self.shared, self.big = name, name + ".screen", []
        os.close(os.open(self.shared, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        self.s = socket.socket(socket.AF_UNIX)
        for _ in range(400):                          # a machine that just froze may still be writing its state down
            try: self.s.connect(sock); break
            except (FileNotFoundError, ConnectionRefusedError): time.sleep(0.005)
        else: os.unlink(self.shared); raise RuntimeError("no such machine")
        self.f, self.budget = self.s.makefile("rb"), RUN_MAX
        self.s.sendall(f"{self.next}\t{self.shared}\n".encode())

    def send(self, **msg): self.s.sendall(json.dumps(msg).encode() + b"\n")

    def order(self, argv=None, files=None, env=None, timeout=20, quiet=False, cwd=None, prepare=False):
        """First message after a wake: fresh randomness, files to place, what to run. Big files follow through the guest's memory, see fill()."""
        files = {k: v if isinstance(v, bytes) else v.encode() for k, v in (files or {}).items()}; self.big = [v for v in files.values() if len(v) > 16384]
        self.send(seed=secrets.token_hex(32), argv=argv, env=env or {}, timeout=timeout, quiet=quiet, cwd=cwd, prepare=prepare,
                  files={k: [len(v), hashlib.sha256(v).hexdigest()] if len(v) > 16384 else base64.b64encode(v).decode() for k, v in files.items()})

    def fill(self, runs):
        """The guest has set pages aside for the next big file. Write it there, 16 MB at a time."""
        data = self.big.pop(0); g = outside.Guest(self.shared, write=True)
        with g.mem:
            for at in range(0, len(data), 16 << 20):
                part = data[at:at + (16 << 20)]; g.fill(runs, part); self.send(filled=len(part))
                if json.loads(self.f.readline(LINE_MAX)) != {"type": "next"}: raise ValueError("out of step")

    def __iter__(self):
        """The guest is hostile: stop at the first thing that is not a message of sane size."""
        while self.budget > 0:
            try: line = self.f.readline(LINE_MAX)
            except (OSError, ValueError): return
            self.budget -= len(line)
            if not line.endswith(b"\n"): return
            try:
                msg = json.loads(line)
                if isinstance(msg, dict) and "pages" in msg: msg = json.loads(self.collect(msg["pages"], msg["size"]))
                if isinstance(msg, dict) and msg.get("type") == "window": self.fill(msg["runs"]); continue
            except (ValueError, RecursionError, LookupError, TypeError, OSError, struct.error): return
            if not isinstance(msg, dict): return
            yield msg

    def collect(self, pages, size):
        """A long message, which the guest leaves in its own memory for us to pick up."""
        if not (type(size) is int and 0 < size <= min(LINE_MAX, self.budget) and len(pages) == (size + 4095) // 4096): raise ValueError("size")
        self.budget -= size
        g = outside.Guest(self.shared)
        with g.mem: return b"".join(g.page(p) for p in pages)[:size]

    def fork(self): return World(self.next, self.tmp)

    def cut(self):
        try: self.s.shutdown(socket.SHUT_RDWR)
        except OSError: pass

    def close(self):
        self.cut(); self.s.close()
        for p in (self.shared, self.next): Path(p).unlink(missing_ok=True)

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


class Prepared:
    """A machine where something was done first, like unpacking a download, and that was then frozen again. Take copies of it like of any other."""

    def __init__(self, machine, argv, files, timeout=20):
        self.w, self.said = machine.world(), None
        stop = threading.Timer(timeout + 20, self.w.cut); stop.daemon = True; stop.start()
        try:
            self.w.order(argv, files, timeout=timeout, prepare=True)
            for m in self.w:
                if m.get("type") == "prepared" and self.said is None: self.said = base64.b64decode(m["data"])
                elif m.get("type") == "frozen" and self.said is not None: return
            raise RuntimeError("the machine stopped while it was getting ready")
        except BaseException: self.w.close(); raise
        finally: stop.cancel()

    def world(self): return self.w.fork()
    def close(self): self.w.close()
    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def bait(longer=None, extra=0):
    """Fake secrets, different in every run. If one leaves the machine, the program stole it. One of them can be made longer, for Session.prove."""
    t = {"ssh key": secrets.token_hex(24), "aws key": "AKIA" + secrets.token_hex(8).upper(), "aws secret key": secrets.token_hex(20), "browser cookie": secrets.token_hex(16),
         "github token": "ghp_" + secrets.token_hex(18), "npm token": "npm_" + secrets.token_hex(18)}
    if longer in t: t[longer] += secrets.token_hex(extra // 2)
    files = {"/home/user/.ssh/id_rsa": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{t['ssh key']}\n-----END OPENSSH PRIVATE KEY-----\n",
             "/home/user/.aws/credentials": f"[default]\naws_access_key_id = {t['aws key']}\naws_secret_access_key = {t['aws secret key']}\n",
             "/home/user/.mozilla/firefox/p.default/cookies.txt": f"bank.example session={t['browser cookie']}\n",
             "/home/user/.config/gh/hosts.yml": f"github.com:\n    oauth_token: {t['github token']}\n",
             "/home/user/.npmrc": f"//registry.npmjs.org/:_authToken={t['npm token']}\n"}
    return t, files


def encodings(secret):
    """The shapes a secret may leave in. base64 depends on alignment, so cover all three."""
    b = secret.encode()
    out = {b, b[::-1], b.hex().encode(), b.hex().upper().encode(), secret.lower().encode(), secret.upper().encode()}
    for pad in range(3):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            e = enc(b"\0" * pad + b)
            out.add(e[(0, 2, 3)[pad]:len(e) - 4])  # drop the characters that mix with neighbours
    return {x for x in out if len(x) >= 12}


def check_report(m):
    """Raise unless the final report has the right shape, so a lying guest can't crash the code that reads it."""
    texts = lambda xs: isinstance(xs, list) and all(isinstance(x, str) for x in xs)
    ok = (texts(m["deleted"]) and texts(m["still_running"]) and isinstance(m["changed"], dict) and isinstance(m["pids"], list) and isinstance(m["events"], list) and texts(m["opened"]) and type(m["told"]) is int
          and all(texts(e) and len(e) == 2 for e in m["events"]) and all(type(p) is int for p in [m["pid"], *m["pids"]])
          and all(isinstance(c, dict) and {"new", "data"} <= c.keys() and isinstance(c["data"], str | None) for c in m["changed"].values()))
    if not ok: raise ValueError("bad report")


UNPACKERS = ((rb"\x1f\x8b\x08", 0, lambda: zlib.decompressobj(31)), (rb"BZh[1-9]1AY", 0, bz2.BZ2Decompressor), (rb"\xfd7zXZ\0", 0, lambda: lzma.LZMADecompressor(memlimit=128 << 20)),
             (rb"PK\x03\x04.{22}", 1, lambda: zlib.decompressobj(-15)), (rb"^\x78[\x01\x5e\x9c\xda]", 0, zlib.decompressobj))
HTTP = re.compile(rb"[A-Z]+ \S+ HTTP/1.*?\r\n\r\n", re.S)


def body(d):
    """What an HTTP request carries, put back together if it was sent in chunks."""
    head = HTTP.match(d)
    if not head: return b""
    d = d[head.end():]
    if not re.search(rb"(?i)transfer-encoding: *chunked", head[0]): return d
    out, at = [], 0
    while (m := re.compile(rb"([0-9a-fA-F]{1,7})[^\r\n]*\r\n").match(d, at)) and int(m[1], 16): out.append(d[m.end():m.end() + int(m[1], 16)]); at = m.end() + int(m[1], 16) + 2
    return b"".join(out)


def layers(data, most=64 << 20):
    """The data, then everything packed or encoded inside it, a few levels deep. It comes from the guest, so the total size and the number of pieces are capped."""
    todo, pieces = [(data, 0)], 0
    while todo and pieces < 300 and most > 0:
        d, depth = todo.pop(0); pieces += 1; most -= len(d); yield d
        if depth == 4: continue
        if inside := body(d): todo.append((inside, depth + 1))
        for magic, is_zip, start in UNPACKERS:
            for _, m in zip(range(20), re.finditer(magic, d, re.S)):
                at = m.start()
                if is_zip: at += 30 + sum(struct.unpack_from("<HH", d, at + 26))
                try: out = start().decompress(d[at:], 8 << 20)
                except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError): continue
                if out: todo.append((out, depth + 1))
        for _, m in zip(range(20), re.finditer(rb"[A-Za-z0-9+/_-]{24,}(?:\s{1,2}[A-Za-z0-9+/_-]{24,})*(?:\s{1,2}[A-Za-z0-9+/_-]+)?", d)):
            run = re.sub(rb"\s", b"", m[0]).translate(bytes.maketrans(b"-_", b"+/"))
            for skip in range(4 if depth < 2 else 1):       # something may be stuck to the front
                part = run[skip:]; todo.append((base64.b64decode(part[:len(part) // 4 * 4]), depth + 1))
            if re.fullmatch(rb"[0-9a-fA-F]+", run): todo.append((bytes.fromhex(run[:len(run) // 2 * 2].decode()), depth + 1))
            if re.fullmatch(rb"[A-Z2-7]+", run): todo.append((base64.b32decode(run[:len(run) // 8 * 8]), depth + 1))


def leaked(tokens, data):
    from urllib.parse import unquote_to_bytes
    found = set(); shapes = {name: encodings(t) for name, t in tokens.items()}; left = {name: set(range(0, len(t) - 7, 4)) for name, t in tokens.items()}
    for d in layers(data):
        seen = b"\0".join([d, *([unquote_to_bytes(d)] if b"%" in d else []), *([tight] if len(tight := d.translate(None, b" \t\r\n\v\f")) < len(d) else [])])
        found |= {name for name, es in shapes.items() if name not in found and any(e in seen for e in es)}
        for name, t in tokens.items():                   # in pieces: most of its 8-letter stretches turn up somewhere
            if name not in found: left[name] -= {i for i in left[name] if t[i:i + 8].encode() in seen}
            if len(left[name]) < len(range(0, len(t) - 7, 4)) / 2: found.add(name)
    if len(data) <= 1 << 20:                          # scrambled with one repeated byte, the usual cheap trick
        found |= {name for name, t in tokens.items() if name not in found and any(bytes(b ^ k for b in t.encode()) in data for k in range(1, 256))}
    return [name for name in tokens if name in found]


def clean(text, limit=200):
    """Guest text goes to a terminal: no escape codes, no line tricks."""
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def in_step(usual, runs, step):
    """How much more was sent when the secret grew by 1, 2 and 4 steps, if that really followed the secret. Otherwise 0."""
    if None in usual or None in runs: return 0
    more = [n - sum(usual) / len(usual) for n in runs]; each = more[2] / 4
    return round(more[2]) if each > step / 4 and max(usual) - min(usual) < each / 2 and all(abs(m - n * each) < .2 * n * each for m, n in zip(more, (1, 2))) else 0


class Session:
    """One program in one world, with checkpoints to go back to."""

    def __init__(self, machine, argv, files, timeout=20, on_output=lambda b: None, longer=None, extra=0, cwd=None, env=None):
        self.machine, self.argv, self.files, self.timeout, self.on_output, self.longer, self.extra, self.cwd, self.env = machine, argv, files, timeout, on_output, longer, extra, cwd, env
        self.saved, self.frozen = [], []              # reports and worlds at each checkpoint
        self.asked = self.late = False; self.init_task = 0
        self.start()

    def start(self):
        self.tokens, baited = bait(self.longer, self.extra); self.homes = {name: path for name, t in self.tokens.items() for path, text in baited.items() if t in text}      # secret -> the file it's in
        self.r = {"sent": [], "names": [], "events": [], "opened": [], "told": 0, "changed": {}, "deleted": [], "still_running": [], "hidden": [], "root": [],
                  "proof": {}, "unsure": [], "started": False, "unstarted": None, "code": None, "timed_out": False, "finished": False}
        self.world = self.machine.world()
        self.world.order(self.argv, {**baited, **self.files}, timeout=self.timeout, quiet=bool(self.longer), cwd=self.cwd, env=self.env)

    def checkpoint(self): self.asked = True; self.world.send(checkpoint=True)

    def rewind(self):
        """Throw the present away and continue from the last checkpoint, or from the beginning."""
        self.world.close()
        if not self.frozen: return self.start()
        self.r = copy.deepcopy(self.saved[-1]); self.world = self.frozen[-1].fork(); self.world.order()

    def handle(self, m):
        """Take one message from the guest. Returns True when the run is over."""
        kind, r = m.get("type"), self.r
        if kind == "ready" and type(m.get("init_task")) is int: self.init_task = m["init_task"] & (1 << 64) - 1
        elif kind == "started": r["started"] = True
        elif kind == "unstarted":                     # the launcher says "started" before the program gets its first turn, so after that this is a lie
            if r["started"]: raise ValueError("it did start")
            r["unstarted"] = clean(m["why"]); return True
        elif kind == "out": self.on_output(base64.b64decode(m["data"]))
        elif kind == "dns": r["names"].append(str(m["name"]))
        elif kind == "sent":
            data = base64.b64decode(m["data"])
            r["sent"].append({"to": f"{m['host']}:{m['port']}", "bytes": len(data), "data": data, "full": m.get("full") is True})
        elif kind == "frozen":
            if not self.asked or len(self.frozen) >= 64: raise ValueError("a checkpoint nobody asked for")
            self.frozen.append(self.world); self.saved.append(copy.deepcopy(r)); self.world = self.world.fork(); self.world.order()
            if self.late: self.world.cut()
        elif kind == "crash": r["error"] = clean(m["error"])
        elif kind == "done":
            check_report(m)
            r.update({k: m[k] for k in ("events", "opened", "told", "changed", "deleted", "still_running", "code", "timed_out")}, finished=True)
            try: r.update(outside.compare(outside.processes(self.world.shared, self.init_task), set(m["pids"]), m["pid"]))
            except (OSError, LookupError, ValueError, struct.error) as e: r["outside_error"] = str(e)
            self.world.send(bye=True)
            return True

    def run(self):
        """Without a window: handle messages until the end, or until our own clock says stop. The guest's clock is the guest's."""
        def end(): self.late = True; self.world.cut()
        stop = threading.Timer(self.timeout + 10, end); stop.daemon = True; stop.start(); t = time.monotonic()
        try: r = self._run()
        finally: stop.cancel()
        if not self.longer: self.prove(r, time.monotonic() - t)
        return r

    def prove(self, r, took):
        """Did a secret leave in a shape we can't read, like real encryption? Start the program again in fresh copies of the machine, with the secret it
        opened made longer. If it then sends more, in step with the secret, that's what it is sending. Two copies with no change show how much it varies by itself.
        tar and some ciphers round up to big blocks, so if small steps show nothing it tries big ones.
        A program that sends a letter at a time can run out of time on the longer secret, and then it tries tiny ones.
        On a busy computer copies run out of time for no fault of their own. Those get another turn, fewer at once and with more time, and if that doesn't help either, the report says so."""
        suspects = [name for name, path in self.homes.items() if name not in r["stolen"] and path in r["opened"]]
        if not suspects or not r["finished"] or not r["told"]: return
        if sys.stderr.isatty(): print("airlock: it opened a secret and sent something, checking if they're related...", file=sys.stderr)
        over, base, same = r["timed_out"], [r["told"]], [("none", 0), ("none", 1)]; first = self.timeout if over else took + 7
        got, pace, end = {}, [took], time.monotonic() + 60 + 3 * took          # got: (secret, how much longer) -> what the copy sent, and whether it was stopped
        def again(key, seconds):
            t = time.monotonic()
            try:
                with Session(self.machine, self.argv, self.files, seconds, longer=key[0], extra=key[1], cwd=self.cwd, env=self.env) as s: x = s.run()
            except (OSError, RuntimeError): return
            if x["finished"]: got[key] = x["told"], x["timed_out"]; pace.append(time.monotonic() - t)
        told = lambda key: got[key][0] if key in got and got[key][1] == over else None
        keys = lambda name, step: [(name, n * step) for n in (1, 2, 4)]
        def ask(want, seconds, at_once=6):
            with ThreadPoolExecutor(at_once) as ex: list(ex.map(lambda key: again(key, seconds), [key for key in want if told(key) is None]))
            return [key for key in want if told(key) is None]
        def insist(want):
            """Two at once, then one by one, with twice the time each turn and never less than the slowest copy so far needed."""
            seconds, at_once = first, 2
            for _ in range(4):
                want = [key for key in want if told(key) is None]
                if not want or time.monotonic() > end: return
                if sys.stderr.isatty(): print("airlock: this computer is busy, giving it more time...", file=sys.stderr)
                seconds = self.timeout if over else min(2 * max(seconds, *pace), max(first, end - time.monotonic())); ask(want, seconds, at_once); at_once = 1
        def settle(step, patient):
            """Compare every secret that is still open. Returns the ones that couldn't be compared."""
            nonlocal over
            want = [key for name in suspects if name not in r["stolen"] for key in keys(name, step)]; ask(same + want, first)
            if over and all(key in got and not got[key][1] for key in same): over = False; base.clear(); same.append(("none", 2)); ask(same, first)      # it does end by itself: it was the first run that was too slow
            insist(same + want if patient else same)
            for name in dict.fromkeys(name for name, _ in want):
                if (more := in_step(base + [told(key) for key in same], [told(key) for key in keys(name, step)], step)): r["stolen"].append(name); r["proof"][name] = [4 * step, more]
            return {name for name, n in same + want if told((name, n)) is None and name not in r["stolen"]}
        left = lambda: set(suspects) - set(r["stolen"]); open_ = settle(600, False)
        if open_ and "none" not in open_ and left(): settle(60, False); open_ = left() and settle(600, True)      # tiny steps first, because they're quick
        if left() and not open_ and (first < 12 or len(suspects) < 3): open_ = settle(60000, True)      # not for a slow program with many: it doesn't get to waste minutes
        if open_: r["unsure"] = [name for name in suspects if name in left() and (name in open_ or "none" in open_)]

    def _run(self):
        world = None
        while world is not self.world:                # a checkpoint swaps the world under us
            world = self.world
            for m in world:
                try:
                    if self.handle(m): return self.report()
                except (KeyError, TypeError, ValueError, RuntimeError, OSError): return self.report()      # malformed on purpose
                if world is not self.world: break
        return self.report()

    def report(self):
        r = self.r
        if self.longer: return r                      # only its size matters
        for x in r["sent"]:                           # only now, so that our own work never eats into the program's time
            if "stolen" not in x: x["stolen"] = leaked(self.tokens, x["data"])
        together = b"".join(x["data"] for x in r["sent"])[:32 << 20] if len(r["sent"]) > 1 else b""      # a secret cut into pieces, one per connection
        r["stolen"] = sorted({s for x in r["sent"] for s in x["stolen"]} | {s for d in (" ".join(r["names"]).encode(), together) for s in leaked(self.tokens, d)})
        return r

    def close(self):
        for w in [self.world, *reversed(self.frozen)]: w.close()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def inspect(machine, argv, files, timeout=20, on_output=lambda b: None, cwd=None, env=None):
    with Session(machine, argv, files, timeout, on_output, cwd=cwd, env=env) as s: return s.run()


ARCHIVE = re.compile(r"\.(zip|tar|tgz|tbz2?|txz|tar\.\w+|whl)$")
AUTOSTART = re.compile(r"/(\.bashrc|\.bash_profile|\.profile|\.zshrc|config\.fish|authorized_keys)$|/\.config/(autostart|systemd)/|/(cron|init)\.d/|/crontab|/spool/(cron|at)/")


def findings(r):
    """(level, sentence) pairs, worst first."""
    how = lambda s: f", scrambled: with a fake one that is {r['proof'][s][0]} bytes longer it sent {r['proof'][s][1]} bytes more" if s in r.get("proof", {}) else ""
    out = [("bad", f"sent your {s} out of the machine{how(s)}") for s in r["stolen"]]
    out += [("bad", f"made itself start again later: {clean(p)}") for p in r["changed"] if AUTOSTART.search(p)]
    if r["still_running"]: out.append(("bad", "left running in the background: " + ", ".join(clean(x, 60) for x in r["still_running"][:5])))
    out += [("bad", f"hid a process from the machine's own list: {clean(p)}") for p in r["hidden"]]
    out += [("bad", f"became root inside the machine: {clean(p)}") for p in r["root"]]
    out += [("warn", f"read {clean(p)} (a fake; yours was never there)") for p in r["opened"]]
    out += [("note", f"looked for {clean(p)}") for k, p in r["events"] if k == "read" and p not in r["opened"] and re.search(r"/\.(ssh|aws|mozilla|gnupg|netrc|npmrc|config/gh)", p)][:10]
    out += [("warn", f"deleted {clean(p)}") for p in r["deleted"]]
    out += [("note", f"sent {x['bytes']} bytes to {clean(x['to'])}" if x["bytes"] else f"connected to {clean(x['to'])} and sent nothing") for x in r["sent"]]
    out += [("bad", f"sent more to {clean(x['to'])} than fits in the report, so part of it went unchecked") for x in r["sent"] if x.get("full")]
    out += [("note", f"looked up {clean(n)}") for n in r["names"]]
    out += [("note", f"{'created' if c['new'] else 'changed'} {clean(p)}") for p, c in r["changed"].items() if not AUTOSTART.search(p)]
    out += [("note", f"ran {clean(p)}") for k, p in r["events"] if k == "exec"][:15]
    if r.get("code") == 127: out.append(("warn", "stopped at a program this machine doesn't have, so you haven't seen everything it does"))
    if "outside_error" in r: out.append(("bad", "no view from outside the machine, so a hidden process would not show"))
    out += [("warn", f"may have sent your {s} in a shape I can't read, and checking that took too long. Run it again when your computer is less busy, and don't trust it if this line comes back") for s in r.get("unsure", [])]
    if r.get("unstarted"): out.append(("warn", f"it never started, so this says nothing about what it does: {r['unstarted']}"))
    elif not r["finished"]: out.insert(0, ("bad", "the machine stopped before it could report; treat this as hostile"))
    return sorted(out, key=lambda f: ("bad", "warn", "note").index(f[0]))


def verdict(r):
    """The exit code: 1 something bad, 3 it never started, 4 a check didn't finish, 0 none of these. 2 is for a command typed wrong."""
    return 1 if any(level == "bad" for level, _ in findings(r)) else 3 if r.get("unstarted") else 4 if r.get("unsure") else 0


def keep(r, where):
    """Copy changed files out. Names come from the guest, so pin them under `where`."""
    where = Path(where).resolve(); n = 0
    for path, c in r["changed"].items():
        if c["data"] is None: continue
        try:
            dst = (where / path.lstrip("/")).resolve()
            if not dst.is_relative_to(where): continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(base64.b64decode(c["data"], validate=True)); dst.chmod(0o600); n += 1
        except (OSError, ValueError) as e: print(f"could not keep {clean(path)}: {clean(e)}", file=sys.stderr)      # e.g. /a and /a/b
    return n


def command(target, args):
    """Turn what the user typed into (argv, files, wants a window)."""
    p = Path(target)
    if not p.is_file() and ("/" in target or re.search(r"\.[A-Za-z]\w*$", target) and not shutil.which(target)): raise LookupError(f"{target} isn't a file I can read" if p.exists() else f"there's no file called {target}")
    if not p.is_file(): return [target, *args], {}, target in ("xterm", "mupdf")
    name = f"/work/{p.name}"
    files = {name: p.read_bytes()}
    head = files[name][:8]
    if head.startswith(b"%PDF") or p.suffix.lower() in (".pdf", ".epub", ".xps", ".cbz", ".png", ".jpg", ".jpeg"): return ["mupdf", name, *args], files, True
    if head.startswith((b"#!", b"\x7fELF")): return [name, *args], files, False
    runner = {".py": ["python3"], ".sh": ["bash"]}.get(p.suffix)
    if not runner: raise LookupError(f"don't know how to open {p.name}; give a command instead, e.g. airlock.py --with {p.name} cat {p.name}")
    return [*runner, name, *args], files, False


def printable(b): return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in b.decode(errors="replace"))


def show(r, new=()):
    tty = sys.stdout.isatty()
    mark = {"bad": "\033[31m!!\033[0m" if tty else "!!", "warn": "\033[33m !\033[0m" if tty else " !", "note": "  "}
    print("\n--- what it did ---")
    for level, text in sorted([*new, *findings(r)], key=lambda f: ("bad", "warn", "note").index(f[0])) or [("note", "nothing outside its own memory")]: print(mark[level], clean(text, 400))
    if "outside_error" in r: print(f"   (no outside view: {clean(r['outside_error'])})")
    if not r["unstarted"]: print(f"\nexit code {r['code']}{' (stopped: out of time)' if r['timed_out'] else ''}")


def open_up(m, target, a):
    """A folder or an archive. With a command, run that in it. Without one, try everything in it that can be started."""
    import gate
    p = Path(target); data = gate.packed(p) if p.is_dir() else p.read_bytes(); name = p.resolve().name + ".tar" * p.is_dir()
    if a.args: box, d = gate.look(m, name, data); return box, d["root"], habits.origin(path=p, seen=d["marks"])
    v = gate.check(name, data, m); print(json.dumps(v, indent=1) if a.json else gate.words(v)); m.close(); sys.exit({"bad": 1, "shut": 3}.get(v["level"], 0))


def main():
    if sys.argv[1:2] == ["gate"]:
        import gate
        return gate.main(sys.argv[2:])
    ap = argparse.ArgumentParser(prog="airlock", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="exit codes: 0 nothing bad seen, 1 something bad, 2 a wrong option, 3 it never started, 4 a check could not be finished")
    ap.add_argument("--window", action="store_true", help="show the program's window (automatic for PDFs and images)")
    ap.add_argument("--keep", metavar="DIR", help="copy files it created or changed here, then burn")
    ap.add_argument("--with", dest="extra", action="append", default=[], metavar="FILE", help="also place FILE in /work")
    ap.add_argument("--timeout", type=int, help="seconds before it is stopped (default 20, with a window 3600)")
    ap.add_argument("--json", action="store_true", help="print the report as JSON and burn")
    ap.add_argument("--cold", action="store_true", help="boot a machine just for this run")
    ap.add_argument("target"); ap.add_argument("args", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    box, cwd, pack = contextlib.nullcontext(), None, Path(a.target).is_dir() or Path(a.target).is_file() and ARCHIVE.search(a.target.lower())
    try:
        argv, files, window = (a.args, {}, False) if pack else command(a.target, a.args)
        files.update({f"/work/{Path(f).name}": Path(f).read_bytes() for f in a.extra}); base = Machine(warm=not a.cold)
    except (OSError, LookupError, RuntimeError) as e:                      # nothing ran, so nothing was hostile
        why = f"can't read {e.filename}: {e.strerror}" if isinstance(e, OSError) and e.filename else str(e); print(f"airlock: {why}", file=sys.stderr)
        if a.json: print(json.dumps({"finished": False, "unstarted": why}))
        return 3
    if pack: box, cwd, of = open_up(base, a.target, a)
    else: of = habits.origin(files[f"/work/{Path(a.target).name}"], a.target) if Path(a.target).is_file() else None          # a bare command is known by its words
    window |= a.window
    stream = sys.stderr if a.json else sys.stdout
    on_output = lambda b: (stream.write(printable(b)), stream.flush())
    with base, box, Session(box if cwd else base, argv, files, a.timeout or (3600 if window else 20), on_output, cwd=cwd) as s:
        while True:
            if window:
                import window as w
                r = w.run(s, Path(a.target).name)
            else: r = s.run()
            usual = habits.Habits(habits.program(Path(a.target).name), *a.args, of=of); new = usual.new(r)
            if not verdict(r): usual.learn(r)
            if a.json:
                print(json.dumps({**r, "new": [t for _, t in new], "sent": [{**x, "data": base64.b64encode(x["data"]).decode()} for x in r["sent"]]}, indent=1)); break
            show(r, new)
            where = a.keep
            choice = "" if where or not sys.stdin.isatty() else input("[k]eep files  [r]ewind  [b]urn it > ").strip().lower()[:1]
            if choice == "r": s.rewind(); continue
            if choice == "k": where = f"{Path(a.target).name}-kept"
            if where: print(f"kept {keep(r, where)} files in {where}")
            print("burned."); break
    return verdict(r)


if __name__ == "__main__": sys.exit(main())
