"""Downloads land in a holding folder, and only what did nothing bad in the machine moves on to Downloads.

    airlock gate on            start checking downloads (and at every login)
    airlock gate               what is held, and why
    airlock gate keep NAME     let it through anyway
    airlock gate drop NAME     delete it
    airlock gate off           stop
"""
import ctypes, html, io, json, os, re, shutil, struct, subprocess, sys, tarfile, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import airlock, habits

HELD, REPORTS = "held", habits.HOME / "reports"
BIGGEST, DOORS, ASIDE, SECONDS, WORKERS = 400 << 20, 40, 6, 8, 8
UNFINISHED = re.compile(r"\.(crdownload|part|partial|download|tmp|opdownload)$|^\.|^Unconfirmed ")
WORST = ("bad", "shut", "odd", "part", "fine")
MISSING = re.compile(r"No module named '([A-Za-z0-9_]+)"); DIED = re.compile(r"ModuleNotFoundError: No module named '([A-Za-z0-9_]+)[^\n]*\s*$")
CALLED = {"cv2": "opencv-python", "yaml": "PyYAML", "bs4": "beautifulsoup4", "PIL": "Pillow", "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "dotenv": "python-dotenv", "sklearn": "scikit-learn", "serial": "pyserial",
          "dateutil": "python-dateutil", "git": "GitPython", "jwt": "PyJWT", "nmap": "python-nmap", "usb": "pyusb", "magic": "python-magic", "OpenSSL": "pyOpenSSL", "pkg_resources": "setuptools<81", "distutils": "setuptools", "psycopg2": "psycopg2-binary", "docx": "python-docx", "telegram": "python-telegram-bot", "attr": "attrs"}


# ---- one download ----

def packed(folder):
    """A folder of yours as one file."""
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t: t.add(folder, Path(folder).resolve().name)
    return b.getvalue()


def look(machine, name, data):
    """Unpack it in the machine. Returns (the machine frozen right after that, what's in it)."""
    p = airlock.Prepared(machine, ["python3", "-I", "/usr/lib/airlock/look.py", f"/work/in/{name}"], {f"/work/in/{name}": data}, 60)
    try:
        d = json.loads(p.said.splitlines()[-1]); texts = lambda xs: all(isinstance(x, str) for x in xs)
        if not (type(d["files"]) is int and isinstance(d["root"], str) and texts(d["needs"]) and all(texts(n) and len(n) == 2 for n in d["notes"]) and all(isinstance(x["name"], str) and isinstance(x["cwd"], str) and texts(x["argv"]) and type(x["main"]) is bool for x in d["doors"]) and texts(d["own"]) and all(type(k) is type(n) is int for k, n in d["marks"])): raise ValueError
        d["marks"] = dict(d["marks"])
        return p, d
    except (ValueError, IndexError, KeyError, TypeError, RecursionError): p.close(); raise RuntimeError("looking inside it failed: " + airlock.clean(p.said[-300:].decode(errors="replace"), 300)) from None


def fetch(names):
    """The Python packages it asks for, downloaded but never started: ready-made ones only, because building one would run its code on your laptop."""
    tool, version = shutil.which("uv"), "%d.%d" % sys.version_info[:2]; pip = shutil.which("pip3")
    if not names or not (tool or pip): return None
    with tempfile.TemporaryDirectory() as d:
        def get(some):
            cmd = [tool, "pip", "install", "-q", "--no-config", "--no-build", "--python", "/usr/bin/python3", "--default-index", "https://pypi.org/simple", "--target", d, "--", *some] if tool else \
                  [pip, "install", "-q", "--isolated", "--only-binary", ":all:", "--python-version", version, "--target", d, "--", *some]
            try: return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=60).returncode == 0
            except (OSError, subprocess.TimeoutExpired): return False
        if not get(names) and len(names) > 1: [get([n]) for n in names[:15]]          # one bad name shouldn't cost the others
        b, size = io.BytesIO(), sum(f.stat().st_size for f in Path(d).rglob("*") if f.is_file())
        if not size or size > BIGGEST: return None
        with tarfile.open(fileobj=b, mode="w") as t: t.add(d, ".")
    return b.getvalue()


def add_packages(machine, data):
    site = "/home/user/.local/lib/python%d.%d/site-packages" % sys.version_info[:2]
    return airlock.Prepared(machine, ["bash", "-c", f"mkdir -p {site} && tar xf /work/in/packages.tar -C {site} && rm /work/in/packages.tar"], {"/work/in/packages.tar": data}, 60)


def added(r, said):
    """What it wrote in the file that starts it again, so you can judge it yourself."""
    for path, c in r["changed"].items():
        if path in said and c["data"]:
            try: lines = [x.strip() for x in airlock.base64.b64decode(c["data"]).decode(errors="replace").splitlines() if x.strip() and not x.strip().startswith("#")]
            except ValueError: return ""
            return airlock.clean("; ".join(lines[:3]), 160)
    return ""


def judge(r, new=()):
    """(level, sentence) for one run. Locked for stealing and hiding, held for what an honest installer may also do."""
    out = [("bad", f"sent your {s} out of the machine") for s in r["stolen"]] + [("bad", f"hid a process: {p}") for p in r["hidden"]] + [("bad", f"became root inside the machine: {p}") for p in r["root"]]
    if r["unstarted"]: return [("shut", f"never started, so nobody has seen what it does: {r['unstarted']}")]      # not "part": the other programs in a download can make up for that, not for this
    if not r["finished"]: out.append(("bad", "broke the machine before it could report"))
    said = {t for _, t in out}
    for level, t in [*airlock.findings(r), *new]:
        if level == "note" or t in said or t.startswith(("sent your ", "hid a ", "became root", "the machine stopped", "no view from outside", "stopped at a program")) or t.startswith("deleted /work/") or t.startswith("left running") and (r["timed_out"] or all(x.startswith("sleep ") for x in r["still_running"])): continue
        if t.startswith("made itself start") and (more := added(r, t)): t += f", with: {more}"
        out.append(("odd", t))
    if r["code"] == 127: out.append(("part", "stopped at a program this machine doesn't have"))
    return out


def harder(door, code, said):
    """The same program once more, pushed: Python and shell scripts past their own errors, exits and waits, any other one with arguments if it stopped for lack of them."""
    argv = door["argv"]
    if argv[0] == "python3" and argv[1] != "-c": return ["python3", "/usr/lib/airlock/push.py", *(argv[1:3] if argv[1] == "-m" else argv[1:2])]
    if argv[0] == "bash": return ["env", "BASH_ENV=/usr/lib/airlock/push.sh", *argv, *(["http://target.example/", "80"] if argv[1] != "-c" else [])]
    if argv[0] == "perl" or argv[0].startswith("/"): return [*argv, "http://target.example/", "80"] if code or re.search(r"(?i)\busage\b|\bargument", said) else None


def check(name, data, machine, learn=True):
    """Everything about one download: {"level", "why": the reasons, "ran": what each program in it did}."""
    name = re.sub(r"[/\0]", "_", name); boxes = []
    try:
        box, d = look(machine, name, data); boxes.append(box)
        why = [(level, t) for level, t in d["notes"] if level in ("odd", "part")]; extra = [t for level, t in d["notes"] if level == "note"]
        have, tried = fetch(d["needs"]), set()
        if have: box = add_packages(box, have); boxes.append(box)
        def run(door):
            def go(argv, seconds): out = []; r = airlock.inspect(box, argv, {}, seconds, out.append, cwd=door["cwd"], env={"PYTHONPATH": f"{d['root']}:{d['root']}/src"}); return r, b"".join(out).decode(errors="replace")
            r, said = go(door["argv"], 5 if door["argv"][0] == "mupdf" else SECONDS); more = None if r["unstarted"] else harder(door, r["code"], said); return r, said, go(more, SECONDS)[0] if more else None
        main = [x for x in d["doors"] if x["main"]]; doors, ran = [*main[:DOORS], *[x for x in d["doors"] if not x["main"]][:ASIDE]], {}
        with ThreadPoolExecutor(WORKERS) as ex:
            todo = doors
            for _ in range(4):
                for door, result in zip(todo, ex.map(run, todo)): ran[door["name"]] = (door, *result)
                lost = {m for _, _, text, _ in ran.values() for m in MISSING.findall(text)} - tried - set(d["own"])
                if not lost: break
                tried |= lost; more = fetch([CALLED.get(m, m) for m in sorted(lost)][:20])
                if not more: break
                box = add_packages(box, more); boxes.append(box); todo = [door for door, _, text, _ in ran.values() if set(MISSING.findall(text)) & lost]
        report, short, of = [], {}, habits.origin(data, seen=d["marks"])
        for title, (door, r, text, second) in ran.items():
            usual = habits.Habits("gate", habits.program(name), title, of=of); found = judge(r, usual.new(r)); first = {t for _, t in found}
            if second: found += [(level, f"{t} (once it was pushed past what stopped it)") for level, t in judge(second) if level != "part" and t not in first and not t.startswith(("deleted", "broke the machine", "left running"))]
            if learn and not airlock.verdict(r): usual.learn(r)
            if r["code"] and (gone := DIED.search(text)): found.append(("part", f"needs {gone[1]}, which I couldn't get"))
            if part := [t for level, t in found if level == "part"]: found = [f for f in found if f[0] != "part"]; short[title] = part[0]
            why += [(level, t if len(ran) == 1 else f"{title}: {t}") for level, t in found]
            report.append({"name": title, "did": [t for _, t in airlock.findings(r) if "/__pycache__/" not in t], "said": text[-1500:], "code": r["code"], "timed_out": r["timed_out"], "started": not r["unstarted"]})
        whole = [x["name"] for x in main[:DOORS] if x["name"] not in short]          # one helper that lacks something is worth a line, not a stop
        if short and not whole: why += [("part", t if len(ran) == 1 else f"{title}: {t}") for title, t in short.items()]
        else: extra += [f"{title}: {t}" for title, t in short.items()]
        why = sorted(dict.fromkeys(why), key=lambda w: WORST.index(w[0])); level = why[0][0] if why else "fine"
        return {"name": name, "level": level, "why": why, "extra": extra, "ran": report, "more": len(d["doors"]) - len(doors), "short": len(short), "files": d["files"], "packages": sorted(set(d["needs"]) | {CALLED.get(m, m) for m in tried}) if boxes[1:] else []}
    except (RuntimeError, OSError, LookupError, ValueError) as e: return {"name": name, "level": "part", "why": [("part", f"the check didn't finish: {airlock.clean(e, 300)}")], "extra": [], "ran": [], "more": 0, "short": 0, "files": 0, "packages": []}
    finally:
        for b in reversed(boxes): b.close()


def plural(n, word): return f"{n} {word}{'s' * (n != 1)}"


def summary(v):
    """One line on what was checked."""
    if not v["ran"]: return "Nothing in it can run." if v["level"] == "fine" else ""
    if all(x["name"].lower().endswith(".pdf") for x in v["ran"]): return "Opened it in the machine, nothing bad seen."
    n, every = sum(x.get("started", True) for x in v["ran"]) - v["short"], len(v["ran"]) + v["more"]
    return "Nothing in it could be started." if v["level"] == "shut" and n < 1 else (f"Ran {n} of the {every} programs in it" if n < every else f"Ran {plural(n, 'program')} from it") + (", nothing bad seen." if v["level"] == "fine" else ".")


def words(v):
    """The whole report as text. Everything in it that came from the guest is cleaned."""
    c = airlock.clean; title = {"bad": "CAUGHT", "shut": "COULDN'T START", "odd": "ODD", "part": "NOT FULLY CHECKED", "fine": "NOTHING BAD SEEN"}[v["level"]]
    out = [f"{c(v['name'])}: {title}", summary(v)] + [f" {'!!' if level == 'bad' else ' !' if level in ('shut', 'odd') else ' ?'} {c(t, 400)}" for level, t in v["why"]] + [f"    {c(t, 300)}" for t in v["extra"]]
    if v["packages"]: out.append("    got these packages for it, inside the machine only: " + c(", ".join(v["packages"]), 400))
    for x in v["ran"]:
        out += ["", f"--- {c(x['name'])} (" + ("never started" if not x.get("started", True) else "still going when time was up" if x["timed_out"] else f"exit code {x['code']}") + ")"] + [f"    {c(t, 300)}" for t in x["did"][:40]]
        out += ["  it said:"] + [f"    {c(line, 300)}" for line in x["said"].strip().splitlines()[-15:]] if x["said"].strip() else []
    return "\n".join(x for x in out if x is not None) + "\n"


# ---- the holding folder ----

def downloads():
    try: p = subprocess.run(["xdg-user-dir", "DOWNLOAD"], capture_output=True, text=True).stdout.strip()
    except OSError: p = ""
    return Path(p) if p and Path(p) != Path.home() else Path.home() / "Downloads"


def stamp(p): st = os.lstat(p); return [st.st_ino, st.st_size, st.st_mtime_ns]


class Gate:
    def __init__(self, to=None, tell=None):
        self.to = Path(to or downloads()); self.held = self.to / HELD; self.tell, self.busy, self.lock = tell or notify, set(), threading.Lock()
        self.held.mkdir(parents=True, exist_ok=True); REPORTS.mkdir(parents=True, exist_ok=True)

    def note(self, name): return REPORTS / (habits.hashlib.sha256(str(self.held / name).encode()).hexdigest()[:16] + ".json")

    def known(self, name):
        """Its report, if the file is still the one that was checked."""
        try: v = json.loads(self.note(name).read_text()); return v if v["stamp"] == stamp(self.held / name) else None
        except (OSError, ValueError, KeyError): return None

    def waiting(self): return sorted(p.name for p in self.held.iterdir() if not p.is_symlink() and p.is_file() and not UNFINISHED.search(p.name) and p.stat().st_size and not (self.held / (p.name + ".part")).exists())

    def take(self, name):
        """Check one file that has fully arrived. It can't be opened from the moment we see it until it's let through."""
        p = self.held / name
        with self.lock:
            if name in self.busy or name not in self.waiting() or self.known(name): return
            self.busy.add(name)
        try:
            os.chmod(p, 0o400)
            with open(p, "rb") as f: os.chmod(p, 0); seen = stamp(p); data = f.read() if seen[1] <= BIGGEST else None
            if data is None: v = {"name": name, "level": "part", "why": [("part", f"it's {seen[1] >> 20} MB, and I check up to {BIGGEST >> 20}")], "extra": [], "ran": [], "more": 0, "short": 0, "files": 0, "packages": []}
            else:
                with airlock.Machine(warm=True) as m: v = check(name, data, m)
            if stamp(p) != seen: return                                            # it changed meanwhile, and that sends a new event
            v["stamp"] = seen; self.note(name).write_text(json.dumps(v)); where = self.keep(name) if v["level"] == "fine" else p
            self.tell(self, v, where); return v
        except FileNotFoundError: return                                         # you took it away
        finally:
            with self.lock: self.busy.discard(name)

    def keep(self, name, anyway=False):
        """Move it to Downloads, without ever replacing what's there."""
        p, v = self.held / name, self.known(name)
        if not v: raise SystemExit(f"{name} hasn't been checked yet")
        if v["level"] in ("bad", "shut") and not anyway: raise SystemExit(f"{name} {'was caught doing something bad' if v['level'] == 'bad' else 'could not be started, so nobody has seen what it does'}. If you're sure: airlock gate keep --anyway {name!r}")
        stem, dot, ext = name.partition("."); n = 0
        while True:
            to = self.to / (name if not n else f"{stem} ({n}){dot}{ext}"); n += 1
            try: os.link(p, to); break
            except FileExistsError: pass
        os.chmod(to, 0o644); p.unlink(); self.note(name).unlink(missing_ok=True); return to

    def drop(self, name):
        if name not in self.waiting(): raise SystemExit(f"nothing called {name} is held")
        (self.held / name).unlink(); self.note(name).unlink(missing_ok=True)

    def watch(self):
        """Sleep until something lands in the folder."""
        libc = ctypes.CDLL(None, use_errno=True); fd = libc.inotify_init1(os.O_CLOEXEC)
        if libc.inotify_add_watch(fd, os.fsencode(self.held), 0x8 | 0x80) < 0: raise OSError(ctypes.get_errno(), "can't watch the folder")      # closed after writing, moved in
        with ThreadPoolExecutor(2) as ex:
            def later(name):
                def go():
                    try: self.take(name)
                    except Exception as e: print(f"gate: {name}: {e!r}", file=sys.stderr, flush=True)
                ex.submit(go)
            for name in self.waiting(): later(name)
            while True:
                b, at = os.read(fd, 1 << 16), 0
                while at < len(b):
                    n = struct.unpack_from("I", b, at + 12)[0]; name = os.fsdecode(b[at + 16:at + 16 + n].rstrip(b"\0")); at += 16 + n
                    if name and not UNFINISHED.search(name): later(name)


def notify(gate, v, where):
    """A notification, with buttons for what's held. It waits for your click on its own thread."""
    c = lambda t, n=160: html.escape(airlock.clean(t, n)); name = c(v["name"], 80); level = v["level"]
    title = {"fine": f"{name} is in Downloads", "odd": f"{name} is held", "part": f"{name} is held", "shut": f"{name} is locked", "bad": f"{name} is locked"}[level]
    lead = {"fine": "", "odd": "Something about it is odd:\n", "part": "I couldn't check all of it:\n", "shut": "It wouldn't start in the test machine:\n", "bad": "Caught in the test machine:\n"}[level]
    first = [t for l, t in v["why"] if l == level][:3]; body = lead + "\n".join(c(t) for t in first) if first else c(summary(v))
    buttons = ([] if level == "fine" else ["--action=drop=Delete"] + ["--action=keep=Keep"] * (level not in ("bad", "shut"))) + ["--action=show=What it did"] * bool(v["ran"] or first)
    cmd = ["notify-send", "--app-name=Airlock", "--icon=" + {"fine": "security-high", "bad": "security-low"}.get(level, "security-medium"), "--urgency=" + ("critical" if level == "bad" else "normal"), *buttons, "--", title, body]
    def wait():
        try: said = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        except OSError: return
        try:
            if said == "keep": gate.keep(v["name"])
            elif said == "drop": gate.drop(v["name"])
            elif said == "show":
                f = REPORTS / (re.sub(r"[^\w.-]", "_", v["name"])[:80] + ".txt"); f.write_text(words(v)); subprocess.run(["xdg-open", str(f)])
                if level != "fine" and (gate.held / v["name"]).exists(): notify(gate, v, where)
        except (SystemExit, OSError) as e: print(f"gate: {e}", file=sys.stderr, flush=True)
    threading.Thread(target=wait, daemon=True).start()


# ---- the command ----

UNIT = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd/user/airlock-gate.service"


def main(args):
    what, rest = args[0] if args else "", args[1:]
    if what == "watch": return Gate().watch()
    if what == "on":
        g = Gate(); UNIT.parent.mkdir(parents=True, exist_ok=True)
        UNIT.write_text(f"[Unit]\nDescription=Airlock checks downloads\n\n[Service]\nExecStart=/usr/bin/python3 \"{str(airlock.ROOT).replace('%', '%%')}/airlock.py\" gate watch\nRestart=on-failure\n" + "".join(f"Environment={k}={os.environ[k]}\n" for k in ("AIRLOCK_KERNEL",) if k in os.environ) + "\n[Install]\nWantedBy=default.target\n")
        for c in (["daemon-reload"], ["enable", "airlock-gate"], ["restart", "airlock-gate"]): subprocess.run(["systemctl", "--user", "-q", *c], check=True)
        print(f"Checking whatever lands in {g.held}\nOne step is yours: set that as the download folder in your browser's settings."); return
    if what == "off": subprocess.run(["systemctl", "--user", "-q", "disable", "--now", "airlock-gate"], check=True); UNIT.unlink(missing_ok=True); print("Off. Set your browser's download folder back too."); return
    g = Gate(); anyway = "--anyway" in rest; rest = [x for x in rest if x != "--anyway"]
    if what == "keep" and len(rest) == 1: print("now at", g.keep(rest[0], anyway)); return
    if what == "drop" and len(rest) == 1: g.drop(rest[0]); print("deleted"); return
    if what: raise SystemExit(__doc__)
    on = subprocess.run(["systemctl", "--user", "-q", "is-active", "airlock-gate"]).returncode == 0; print(f"The gate is {'on' if on else 'off'}. Holding folder: {g.held}")
    for name in g.waiting(): v = g.known(name); print(f"\n{airlock.clean(name)}: not checked yet" if not v else "\n" + words(v).split("\n\n---")[0].rstrip())
